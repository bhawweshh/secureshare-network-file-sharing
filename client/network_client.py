"""TLS/TCP socket client with background frame demultiplexing and request correlation."""

from __future__ import annotations

import hashlib
import logging
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from common.config import ClientConfig
from common.constants import (
    Command,
    FRAME_TYPE_BINARY_CHUNK,
    FRAME_TYPE_CONTROL_JSON,
    MSG_TYPE_NOTIFICATION,
    MSG_TYPE_PROGRESS,
    MSG_TYPE_RESPONSE,
)
from common.protocol import (
    BinaryChunk,
    ConnectionClosedError,
    IdleTimeoutError,
    ProtocolError,
    build_request,
    generate_id,
    recv_frame,
    send_binary_chunk,
    send_control_message,
)
from common.utilities import setup_logger
from client.notification_handler import NotificationHandler
from server.security import create_client_ssl_context


class ClientRequestError(Exception):
    """Raised when the server rejects a request with an error status code."""

    def __init__(
        self,
        message: str,
        error_code: str = "ERROR",
        status_code: int = 500,
        payload: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.status_code = status_code
        self.payload = payload or {}


@dataclass
class PendingRequest:
    """Correlation handle for an in-flight synchronous control request."""

    request_id: str
    event: threading.Event = field(default_factory=threading.Event)
    response: dict[str, Any] | None = None
    error: Exception | None = None


@dataclass
class ActiveDownload:
    """Tracks an active binary download stream routed by the receiver thread."""

    transfer_id: str
    temp_path: Path
    file_handle: Any
    expected_size: int | None = None
    expected_sha256: str | None = None
    filename: str = ""
    bytes_received: int = 0
    expected_chunk_index: int = 0
    hasher: Any = field(default_factory=hashlib.sha256)
    started_at: float = field(default_factory=time.monotonic)
    done_event: threading.Event = field(default_factory=threading.Event)
    error: str | None = None
    progress_cb: Callable[[dict[str, Any]], None] | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)


class NetworkClient:
    """Thread-safe native TLS/TCP client for SecureShare."""

    def __init__(
        self,
        config: ClientConfig,
        notification_handler: NotificationHandler | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.config = config
        self.notification_handler = notification_handler or NotificationHandler()
        self.logger = logger or setup_logger(
            "secureshare.client",
            config.logging_dir,
            "client.log",
            level=config.log_level,
            console=False,
        )
        self._sock: ssl.SSLSocket | None = None
        self._send_lock = threading.Lock()
        self._ssl_io_lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._stop_event = threading.Event()
        self._recv_thread: threading.Thread | None = None

        self._pending: dict[str, PendingRequest] = {}
        self._downloads: dict[str, ActiveDownload] = {}
        self._progress_listeners: dict[str, Callable[[dict[str, Any]], None]] = {}

        self.session_id: str | None = None
        self.username: str | None = None
        self.connected_host: str | None = None
        self.connected_port: int | None = None
        self.server_info: dict[str, Any] = {}
        self.on_disconnect: Callable[[str], None] | None = None

    @property
    def is_connected(self) -> bool:
        with self._state_lock:
            return self._sock is not None and not self._stop_event.is_set()

    @property
    def is_authenticated(self) -> bool:
        return self.is_connected and self.session_id is not None

    def connect(self, server_ip: str | None = None, server_port: int | None = None) -> dict[str, Any]:
        """Establish a TLS-verified TCP connection and perform CONNECT handshake."""
        host = (server_ip or self.config.server_ip).strip()
        port = int(server_port if server_port is not None else self.config.server_port)

        if self.is_connected:
            self.disconnect()

        ssl_ctx = create_client_ssl_context(self.config.trusted_cert_path)
        raw_sock = socket.create_connection((host, port), timeout=10.0)
        try:
            tls_sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=host)
            tls_sock.setblocking(False)
        except Exception:
            raw_sock.close()
            raise

        with self._state_lock:
            self._sock = tls_sock
            self.connected_host = host
            self.connected_port = port
            self._stop_event.clear()

        self._recv_thread = threading.Thread(target=self._recv_loop, name="ClientRecvLoop", daemon=True)
        self._recv_thread.start()

        try:
            resp = self.send_request(Command.CONNECT)
            self.server_info = resp.get("payload", {})
            self.logger.info("Connected via TLS to %s:%s", host, port)
            return self.server_info
        except Exception:
            self.disconnect()
            raise

    def disconnect(self) -> None:
        """Gracefully close the connection and release local resources."""
        if self._sock is None and self._stop_event.is_set():
            return

        if self.is_connected:
            try:
                req = build_request(
                    Command.DISCONNECT,
                    session_id=self.session_id,
                    username=self.username,
                )
                send_control_message(
                    self._sock,
                    req,
                    send_lock=self._send_lock,
                    max_message_size=self.config.max_message_size,
                    ssl_io_lock=self._ssl_io_lock,
                )
            except OSError:
                pass

        self._stop_event.set()
        with self._state_lock:
            sock = self._sock
            self._sock = None
            self.session_id = None
            self.username = None

        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

        if self._recv_thread is not None and self._recv_thread.is_alive():
            if threading.current_thread() is not self._recv_thread:
                self._recv_thread.join(timeout=2.0)

        self._fail_all_inflight("Disconnected from server")
        self.logger.info("Disconnected from server")

    def send_request(
        self,
        command: Command | str,
        payload: dict[str, Any] | None = None,
        path: str | None = None,
        transfer_id: str | None = None,
        timeout: float = 20.0,
    ) -> dict[str, Any]:
        """Send a control request and wait for its correlated server response."""
        sock = self._sock
        if sock is None or self._stop_event.is_set():
            raise ConnectionError("Not connected to server")

        req_id = generate_id()
        req = build_request(
            command=command,
            payload=payload,
            request_id=req_id,
            session_id=self.session_id,
            username=self.username,
            path=path,
            transfer_id=transfer_id,
        )
        pending = PendingRequest(request_id=req_id)
        with self._state_lock:
            self._pending[req_id] = pending

        try:
            send_control_message(
                sock,
                req,
                send_lock=self._send_lock,
                max_message_size=self.config.max_message_size,
                ssl_io_lock=self._ssl_io_lock,
            )
        except Exception as exc:
            with self._state_lock:
                self._pending.pop(req_id, None)
            raise ConnectionError(f"Failed to send {command} request: {exc}") from exc

        if not pending.event.wait(timeout=timeout):
            with self._state_lock:
                self._pending.pop(req_id, None)
            raise TimeoutError(f"Timed out waiting for response to {command}")

        if pending.error is not None:
            raise pending.error

        assert pending.response is not None
        resp = pending.response
        status = int(resp.get("status_code") or 500)
        if status >= 400:
            raise ClientRequestError(
                resp.get("error_message") or f"Request {command} failed with status {status}",
                error_code=str(resp.get("error_code") or "ERROR"),
                status_code=status,
                payload=resp.get("payload") or {},
            )
        return resp

    def send_chunk(self, transfer_id: str, chunk_index: int, data: bytes) -> None:
        """Send one binary file-transfer chunk safely under write lock."""
        sock = self._sock
        if sock is None or self._stop_event.is_set():
            raise ConnectionError("Not connected to server")
        send_binary_chunk(
            sock,
            transfer_id=transfer_id,
            chunk_index=chunk_index,
            data=data,
            send_lock=self._send_lock,
            max_message_size=self.config.max_message_size,
            ssl_io_lock=self._ssl_io_lock,
        )

    def register_progress_listener(self, transfer_id: str, callback: Callable[[dict[str, Any]], None]) -> None:
        with self._state_lock:
            self._progress_listeners[transfer_id] = callback

    def unregister_progress_listener(self, transfer_id: str) -> None:
        with self._state_lock:
            self._progress_listeners.pop(transfer_id, None)

    def register_download(self, download: ActiveDownload) -> None:
        with self._state_lock:
            self._downloads[download.transfer_id] = download

    def unregister_download(self, transfer_id: str) -> None:
        with self._state_lock:
            self._downloads.pop(transfer_id, None)

    # ------------------------------------------------------------------
    # Receiver loop
    # ------------------------------------------------------------------

    def _recv_loop(self) -> None:
        reason = "Connection closed"
        unexpected = False
        try:
            while not self._stop_event.is_set():
                sock = self._sock
                if sock is None:
                    break
                try:
                    frame_type, content = recv_frame(
                        sock,
                        max_message_size=self.config.max_message_size,
                        ssl_io_lock=self._ssl_io_lock,
                        idle_timeout=min(1.5, float(self.config.socket_timeout)),
                    )
                except IdleTimeoutError:
                    continue
                except (ConnectionClosedError, ProtocolError) as exc:
                    reason = str(exc)
                    unexpected = not self._stop_event.is_set()
                    break

                if frame_type == FRAME_TYPE_CONTROL_JSON:
                    assert isinstance(content, dict)
                    self._dispatch_control(content)
                elif frame_type == FRAME_TYPE_BINARY_CHUNK:
                    assert isinstance(content, BinaryChunk)
                    self._dispatch_binary_chunk(content)
        except Exception as exc:
            reason = f"Receiver loop error: {exc}"
            unexpected = not self._stop_event.is_set()
            self.logger.exception("Client receiver error: %s", exc)
        finally:
            self._stop_event.set()
            with self._state_lock:
                if self._sock is not None:
                    try:
                        self._sock.close()
                    except OSError:
                        pass
                    self._sock = None
                self.session_id = None
                self.username = None
            self._fail_all_inflight(reason)
            if unexpected:
                self.notification_handler.push_local_status("DISCONNECTED", f"Connection lost: {reason}")
                if self.on_disconnect is not None:
                    self.on_disconnect(reason)

    def _dispatch_control(self, msg: dict[str, Any]) -> None:
        mtype = msg.get("message_type")
        if mtype == MSG_TYPE_RESPONSE:
            req_id = msg.get("request_id")
            if req_id:
                with self._state_lock:
                    pending = self._pending.pop(req_id, None)
                if pending is not None:
                    pending.response = msg
                    pending.event.set()
            return

        if mtype == MSG_TYPE_NOTIFICATION:
            self.notification_handler.push(msg)
            return

        if mtype == MSG_TYPE_PROGRESS:
            tid = msg.get("transfer_id")
            payload = msg.get("payload") or {}
            if tid:
                with self._state_lock:
                    cb = self._progress_listeners.get(tid)
                    dl = self._downloads.get(tid)
                if cb is not None:
                    cb(msg)
                if dl is not None and payload.get("transfer_type") == "DOWNLOAD":
                    status = payload.get("status")
                    if status == "COMPLETED":
                        dl.done_event.set()
                    elif status == "FAILED":
                        dl.error = msg.get("error_message") or "Download failed"
                        dl.done_event.set()
            return

    def _dispatch_binary_chunk(self, chunk: BinaryChunk) -> None:
        with self._state_lock:
            dl = self._downloads.get(chunk.transfer_id)
        if dl is None:
            return
        with dl.lock:
            if dl.done_event.is_set():
                return
            if chunk.chunk_index != dl.expected_chunk_index:
                dl.error = f"Out-of-order download chunk {chunk.chunk_index} (expected {dl.expected_chunk_index})"
                dl.done_event.set()
                return
            try:
                dl.file_handle.write(chunk.data)
                dl.hasher.update(chunk.data)
                dl.bytes_received += len(chunk.data)
                dl.expected_chunk_index += 1
            except OSError as exc:
                dl.error = f"Local disk write failed: {exc}"
                dl.done_event.set()
                return

            if dl.progress_cb is not None:
                total = dl.expected_size if dl.expected_size is not None else dl.bytes_received
                elapsed = max(0.001, time.monotonic() - dl.started_at)
                pct = 100.0 if total == 0 else min(100.0, (dl.bytes_received / total) * 100.0)
                dl.progress_cb({
                    "transfer_id": dl.transfer_id,
                    "transfer_type": "DOWNLOAD",
                    "filename": dl.filename,
                    "bytes_transferred": dl.bytes_received,
                    "total_bytes": total,
                    "percent": round(pct, 2),
                    "speed_bps": round(dl.bytes_received / elapsed, 2),
                    "status": "IN_PROGRESS",
                })

    def _fail_all_inflight(self, reason: str) -> None:
        with self._state_lock:
            pending_list = list(self._pending.values())
            self._pending.clear()
            download_list = list(self._downloads.values())
            self._downloads.clear()

        for p in pending_list:
            p.error = ConnectionError(reason)
            p.event.set()
        for dl in download_list:
            dl.error = dl.error or reason
            dl.done_event.set()

    # ------------------------------------------------------------------
    # High-level API methods
    # ------------------------------------------------------------------

    def ping(self) -> dict[str, Any]:
        return self.send_request(Command.PING)["payload"]

    def register(self, username: str, password: str) -> dict[str, Any]:
        resp = self.send_request(Command.REGISTER, {"username": username, "password": password})
        return resp["payload"]["user"]

    def login(self, username: str, password: str) -> dict[str, Any]:
        resp = self.send_request(Command.LOGIN, {"username": username, "password": password})
        data = resp["payload"]
        with self._state_lock:
            self.session_id = data["session_id"]
            self.username = data["username"]
        return data

    def logout(self) -> None:
        if self.session_id:
            try:
                self.send_request(Command.LOGOUT)
            finally:
                with self._state_lock:
                    self.session_id = None
                    self.username = None

    def list_folder(self, folder_path: str = "/", password: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"folder_path": folder_path}
        if password is not None:
            payload["password"] = password
        return self.send_request(Command.LIST, payload=payload, path=folder_path)["payload"]

    def create_folder(self, parent_path: str, name: str, password: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"parent_path": parent_path, "name": name}
        if password:
            payload["password"] = password
        return self.send_request(Command.MKDIR, payload=payload)["payload"]["folder"]

    def create_folders_recursive(self, target_path: str, password: str | None = None) -> list[dict[str, Any]]:
        payload: dict[str, Any] = {"target_path": target_path}
        if password:
            payload["password"] = password
        return self.send_request(Command.MKDIR_RECURSIVE, payload=payload, path=target_path)["payload"]["created_folders"]

    def create_file(
        self,
        folder_path: str,
        filename: str,
        content: str = "",
        password: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "folder_path": folder_path,
            "filename": filename,
            "content": content,
        }
        if password:
            payload["password"] = password
        return self.send_request(Command.CREATE_FILE, payload=payload)["payload"]["file"]

    def delete_file(self, file_path: str, password: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if password is not None:
            payload["password"] = password
        return self.send_request(Command.DELETE_FILE, payload=payload, path=file_path)["payload"]["deleted"]

    def delete_folder(self, folder_path: str, recursive: bool = False, password: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"recursive": recursive}
        if password is not None:
            payload["password"] = password
        return self.send_request(Command.DELETE_FOLDER, payload=payload, path=folder_path)["payload"]["deleted"]

    def get_metadata(self, file_path: str, password: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if password is not None:
            payload["password"] = password
        return self.send_request(Command.GET_METADATA, payload=payload, path=file_path)["payload"]["metadata"]

    def search(self, **filters: Any) -> list[dict[str, Any]]:
        clean_filters = {k: v for k, v in filters.items() if v not in (None, "")}
        return self.send_request(Command.SEARCH, payload=clean_filters)["payload"]["results"]

    def set_password(
        self,
        resource_type: str,
        path: str,
        password: str,
        old_password: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"resource_type": resource_type, "password": password}
        if old_password is not None:
            payload["old_password"] = old_password
        return self.send_request(Command.SET_PASSWORD, payload=payload, path=path)["payload"]

    def verify_password(self, resource_type: str, path: str, password: str) -> dict[str, Any]:
        payload = {"resource_type": resource_type, "password": password}
        return self.send_request(Command.VERIFY_PASSWORD, payload=payload, path=path)["payload"]

    def remove_password(self, resource_type: str, path: str, password: str) -> dict[str, Any]:
        payload = {"resource_type": resource_type, "password": password}
        return self.send_request(Command.REMOVE_PASSWORD, payload=payload, path=path)["payload"]
