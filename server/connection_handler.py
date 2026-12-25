"""Per-client threaded TLS connection handler and command dispatcher."""

from __future__ import annotations

import logging
import socket
import ssl
import threading
import time
from pathlib import Path
from typing import Any

from common.config import ServerConfig
from common.constants import (
    Command,
    ErrorCode,
    FRAME_TYPE_BINARY_CHUNK,
    FRAME_TYPE_CONTROL_JSON,
    MSG_TYPE_REQUEST,
    NotificationEvent,
    PROTOCOL_VERSION,
    StatusCode,
)
from common.protocol import (
    BinaryChunk,
    ConnectionClosedError,
    IdleTimeoutError,
    MessageTooLargeError,
    ProtocolError,
    build_progress,
    build_response,
    generate_id,
    recv_frame,
    send_binary_chunk,
    send_control_message,
)
from common.utilities import split_virtual_path, utc_now_iso
from server.database import DuplicateResourceError
from server.file_manager import FileManager, FileOperationError, ResourcePasswordRequiredError
from server.notification_manager import NotificationManager
from server.user_manager import AuthenticationError, UserManager, UserSession


ERROR_TO_STATUS: dict[ErrorCode, StatusCode] = {
    ErrorCode.INVALID_MESSAGE: StatusCode.BAD_REQUEST,
    ErrorCode.INVALID_COMMAND: StatusCode.BAD_REQUEST,
    ErrorCode.MESSAGE_TOO_LARGE: StatusCode.PAYLOAD_TOO_LARGE,
    ErrorCode.AUTH_REQUIRED: StatusCode.UNAUTHORIZED,
    ErrorCode.INVALID_CREDENTIALS: StatusCode.UNAUTHORIZED,
    ErrorCode.AUTH_LOCKED: StatusCode.TOO_MANY_REQUESTS,
    ErrorCode.DUPLICATE_USERNAME: StatusCode.CONFLICT,
    ErrorCode.INVALID_USERNAME: StatusCode.BAD_REQUEST,
    ErrorCode.INVALID_PASSWORD: StatusCode.BAD_REQUEST,
    ErrorCode.INVALID_PATH: StatusCode.BAD_REQUEST,
    ErrorCode.PATH_TRAVERSAL: StatusCode.FORBIDDEN,
    ErrorCode.NOT_FOUND: StatusCode.NOT_FOUND,
    ErrorCode.ALREADY_EXISTS: StatusCode.CONFLICT,
    ErrorCode.FOLDER_NOT_EMPTY: StatusCode.CONFLICT,
    ErrorCode.FILE_TOO_LARGE: StatusCode.PAYLOAD_TOO_LARGE,
    ErrorCode.PASSWORD_REQUIRED: StatusCode.LOCKED,
    ErrorCode.WRONG_RESOURCE_PASSWORD: StatusCode.LOCKED,
    ErrorCode.ACCESS_DENIED: StatusCode.FORBIDDEN,
    ErrorCode.CHECKSUM_MISMATCH: StatusCode.BAD_REQUEST,
    ErrorCode.TRANSFER_INTERRUPTED: StatusCode.BAD_REQUEST,
    ErrorCode.DATABASE_ERROR: StatusCode.INTERNAL_ERROR,
    ErrorCode.STORAGE_ERROR: StatusCode.INTERNAL_ERROR,
    ErrorCode.SERVER_BUSY: StatusCode.TOO_MANY_REQUESTS,
}


class ClientConnectionHandler(threading.Thread):
    """Dedicated worker thread managing one TLS client socket."""

    def __init__(
        self,
        client_socket: ssl.SSLSocket | socket.socket,
        client_address: tuple[str, int],
        config: ServerConfig,
        user_manager: UserManager,
        file_manager: FileManager,
        notification_manager: NotificationManager,
        on_close_callback: Any = None,
        logger: logging.Logger | None = None,
    ) -> None:
        super().__init__(name=f"Client-{client_address[0]}:{client_address[1]}", daemon=True)
        self.sock = client_socket
        self.client_address = client_address
        self.client_addr_str = f"{client_address[0]}:{client_address[1]}"
        self.config = config
        self.user_manager = user_manager
        self.file_manager = file_manager
        self.notification_manager = notification_manager
        self.on_close_callback = on_close_callback
        self.logger = logger or logging.getLogger("secureshare.server")

        self._send_lock = threading.Lock()
        self._ssl_io_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._session: UserSession | None = None
        self._cancelled_downloads: set[str] = set()
        self._transfer_threads: list[threading.Thread] = []
        self._threads_lock = threading.Lock()

    @property
    def session(self) -> UserSession | None:
        return self._session

    def send_control(self, message: dict[str, Any]) -> None:
        """Thread-safe transmission of a JSON control frame."""
        send_control_message(
            self.sock,
            message,
            send_lock=self._send_lock,
            max_message_size=self.config.max_message_size,
            ssl_io_lock=self._ssl_io_lock,
        )

    def stop(self) -> None:
        """Signal the handler thread to exit and close its socket."""
        self._stop_event.set()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass

    def run(self) -> None:
        if self._stop_event.is_set():
            self._cleanup()
            return
        self.logger.info("Accepted connection from %s", self.client_addr_str)
        try:
            self.sock.setblocking(False)
        except OSError:
            self._cleanup()
            return
        idle_elapsed = 0.0
        self.notification_manager.register_client(self)

        try:
            while not self._stop_event.is_set():
                try:
                    frame_type, content = recv_frame(
                        self.sock,
                        max_message_size=self.config.max_message_size,
                        ssl_io_lock=self._ssl_io_lock,
                        idle_timeout=min(1.5, float(self.config.socket_timeout)),
                    )
                    idle_elapsed = 0.0
                except IdleTimeoutError:
                    idle_elapsed += min(1.5, float(self.config.socket_timeout))
                    if idle_elapsed >= self.config.socket_timeout:
                        self.logger.info("Closing idle connection from %s", self.client_addr_str)
                        break
                    continue
                except MessageTooLargeError as exc:
                    self.logger.warning("Oversized message from %s: %s", self.client_addr_str, exc)
                    self._safe_send_error(None, "UNKNOWN", ErrorCode.MESSAGE_TOO_LARGE, str(exc))
                    break
                except ProtocolError as exc:
                    self.logger.warning("Protocol error from %s: %s", self.client_addr_str, exc)
                    self._safe_send_error(None, "UNKNOWN", exc.error_code, str(exc))
                    continue
                except ConnectionClosedError as exc:
                    self.logger.info("Client %s disconnected: %s", self.client_addr_str, exc)
                    break

                if frame_type == FRAME_TYPE_CONTROL_JSON:
                    assert isinstance(content, dict)
                    should_continue = self._handle_control_message(content)
                    if not should_continue:
                        break
                elif frame_type == FRAME_TYPE_BINARY_CHUNK:
                    assert isinstance(content, BinaryChunk)
                    self._handle_binary_chunk(content)
        except Exception as exc:
            self.logger.exception("Unhandled exception in client handler %s: %s", self.client_addr_str, exc)
        finally:
            self._cleanup()

    def _cleanup(self) -> None:
        self._stop_event.set()
        self.notification_manager.unregister_client(self)
        if self._session is not None:
            cleaned = self.file_manager.cleanup_session_uploads(self._session.session_id)
            if cleaned:
                self.logger.info(
                    "Cleaned %d incomplete upload(s) for disconnected session %s",
                    cleaned,
                    self._session.session_id,
                )
            self.user_manager.logout(self._session.session_id)
            self._session = None

        with self._threads_lock:
            threads = list(self._transfer_threads)
        for t in threads:
            if t.is_alive():
                t.join(timeout=1.0)

        try:
            self.sock.close()
        except OSError:
            pass

        if self.on_close_callback is not None:
            self.on_close_callback(self)
        self.logger.info("Closed connection handler for %s", self.client_addr_str)

    def _safe_send_error(
        self,
        request_id: str | None,
        command: str,
        error_code: ErrorCode,
        error_message: str,
        extra_payload: dict[str, Any] | None = None,
    ) -> None:
        status = ERROR_TO_STATUS.get(error_code, StatusCode.INTERNAL_ERROR)
        resp = build_response(
            request_id=request_id,
            command=command,
            status_code=status,
            payload=extra_payload or {},
            error_code=error_code,
            error_message=error_message,
            session_id=self._session.session_id if self._session else None,
            username=self._session.username if self._session else None,
        )
        try:
            self.send_control(resp)
        except OSError:
            pass

    def _require_auth(self) -> UserSession:
        if self._session is None:
            raise FileOperationError("Authentication required. Please log in first.", ErrorCode.AUTH_REQUIRED)
        return self._session

    # ------------------------------------------------------------------
    # Control message routing
    # ------------------------------------------------------------------

    def _handle_control_message(self, msg: dict[str, Any]) -> bool:
        msg_type = msg.get("message_type")
        command = str(msg.get("command", "")).upper()
        request_id = msg.get("request_id")
        payload = msg.get("payload") or {}
        path = msg.get("path") or payload.get("path")

        if msg_type != MSG_TYPE_REQUEST:
            self._safe_send_error(request_id, command or "UNKNOWN", ErrorCode.INVALID_MESSAGE, "Expected REQUEST message_type")
            return True

        try:
            if command == Command.CONNECT.value:
                self._send_ok(
                    request_id,
                    command,
                    {
                        "protocol_version": PROTOCOL_VERSION,
                        "chunk_size": self.config.chunk_size,
                        "max_file_size": self.config.max_file_size,
                        "max_message_size": self.config.max_message_size,
                        "server_time": utc_now_iso(),
                    },
                )
                return True

            if command == Command.PING.value:
                self._send_ok(request_id, command, {"pong": True, "server_time": utc_now_iso()})
                return True

            if command == Command.DISCONNECT.value:
                if self._session is not None:
                    self.file_manager.cleanup_session_uploads(self._session.session_id)
                    self.user_manager.logout(self._session.session_id)
                    self._session = None
                self._send_ok(request_id, command, {"disconnected": True})
                return False

            if command == Command.REGISTER.value:
                username = payload.get("username", "")
                password = payload.get("password", "")
                user_info = self.user_manager.register_user(username, password)
                self._send_ok(request_id, command, {"user": user_info}, status_code=StatusCode.CREATED)
                return True

            if command == Command.LOGIN.value:
                username = payload.get("username", "")
                password = payload.get("password", "")
                if self._session is not None:
                    self.user_manager.logout(self._session.session_id)
                    self._session = None
                session = self.user_manager.login(username, password, self.client_addr_str)
                self._session = session
                self._send_ok(
                    request_id,
                    command,
                    {
                        "session_id": session.session_id,
                        "username": session.username,
                        "user_id": session.user_id,
                        "connected_at": session.connected_at,
                    },
                )
                return True

            if command == Command.LOGOUT.value:
                if self._session is not None:
                    self.file_manager.cleanup_session_uploads(self._session.session_id)
                    self.user_manager.logout(self._session.session_id)
                    self._session = None
                self._send_ok(request_id, command, {"logged_out": True})
                return True

            # Commands below require an authenticated session
            session = self._require_auth()

            if command == Command.LIST.value:
                target_path = path or payload.get("folder_path") or "/"
                listing = self.file_manager.list_directory(
                    session,
                    folder_path=target_path,
                    password=payload.get("password"),
                )
                self._send_ok(request_id, command, listing, path=listing["folder_path"])

            elif command == Command.MKDIR.value:
                parent_path = payload.get("parent_path", "/")
                name = payload.get("name", "")
                folder = self.file_manager.create_folder(
                    session,
                    parent_path=parent_path,
                    name=name,
                    password=payload.get("password"),
                )
                self._send_ok(request_id, command, {"folder": folder}, status_code=StatusCode.CREATED, path=folder["virtual_path"])
                self.notification_manager.broadcast_resource_event(
                    event=NotificationEvent.FOLDER_CREATED.value,
                    folder_path=parent_path,
                    resource_path=folder["virtual_path"],
                    actor_username=session.username,
                    details={"folder": folder},
                )

            elif command == Command.MKDIR_RECURSIVE.value:
                target_path = path or payload.get("target_path", "")
                created = self.file_manager.create_folders_recursive(
                    session,
                    target_path=target_path,
                    password=payload.get("password"),
                )
                self._send_ok(request_id, command, {"created_folders": created}, status_code=StatusCode.CREATED, path=target_path)
                if created:
                    parent_path, _ = split_virtual_path(created[0]["virtual_path"])
                    self.notification_manager.broadcast_resource_event(
                        event=NotificationEvent.FOLDER_CREATED.value,
                        folder_path=parent_path,
                        resource_path=created[-1]["virtual_path"],
                        actor_username=session.username,
                        details={"created_folders": created},
                    )

            elif command == Command.CREATE_FILE.value:
                folder_path = payload.get("folder_path", "/")
                filename = payload.get("filename", "")
                content_text = payload.get("content", "")
                if not isinstance(content_text, str):
                    raise FileOperationError("content must be a UTF-8 string", ErrorCode.INVALID_MESSAGE)
                meta = self.file_manager.create_file(
                    session,
                    folder_path=folder_path,
                    filename=filename,
                    content_bytes=content_text.encode("utf-8"),
                    password=payload.get("password"),
                )
                self._send_ok(request_id, command, {"file": meta}, status_code=StatusCode.CREATED, path=meta["virtual_path"])
                self.notification_manager.broadcast_resource_event(
                    event=NotificationEvent.FILE_CREATED.value,
                    folder_path=meta["folder_path"],
                    resource_path=meta["virtual_path"],
                    actor_username=session.username,
                    details={"file": meta},
                )

            elif command == Command.UPLOAD.value:
                self._handle_upload_command(session, request_id, msg, payload)

            elif command == Command.DOWNLOAD.value:
                self._handle_download_command(session, request_id, path, msg, payload)

            elif command == Command.SEARCH.value:
                results = self.file_manager.search(session, payload)
                self._send_ok(request_id, command, {"results": results, "count": len(results)})

            elif command == Command.GET_METADATA.value:
                target_path = path or ""
                meta = self.file_manager.get_metadata(session, target_path, password=payload.get("password"))
                self._send_ok(request_id, command, {"metadata": meta}, path=meta["virtual_path"])

            elif command == Command.DELETE_FILE.value:
                target_path = path or ""
                deleted = self.file_manager.delete_file(session, target_path, password=payload.get("password"))
                self._send_ok(request_id, command, {"deleted": deleted}, path=deleted["virtual_path"])
                self.notification_manager.broadcast_resource_event(
                    event=NotificationEvent.FILE_DELETED.value,
                    folder_path=deleted["folder_path"],
                    resource_path=deleted["virtual_path"],
                    actor_username=session.username,
                    details={"deleted": deleted},
                )

            elif command == Command.DELETE_FOLDER.value:
                target_path = path or ""
                recursive = bool(payload.get("recursive", False))
                deleted = self.file_manager.delete_folder(
                    session,
                    target_path,
                    recursive=recursive,
                    password=payload.get("password"),
                )
                self._send_ok(request_id, command, {"deleted": deleted}, path=deleted["virtual_path"])
                self.notification_manager.broadcast_resource_event(
                    event=NotificationEvent.FOLDER_DELETED.value,
                    folder_path=deleted["parent_path"],
                    resource_path=deleted["virtual_path"],
                    actor_username=session.username,
                    details={"deleted": deleted},
                )

            elif command == Command.SET_PASSWORD.value:
                res_type = payload.get("resource_type", "")
                target_path = path or ""
                new_pw = payload.get("password", "")
                old_pw = payload.get("old_password")
                result = self.file_manager.set_password(session, res_type, target_path, new_pw, old_password=old_pw)
                self._send_ok(request_id, command, result, path=result["path"])
                folder_for_event = result["path"] if res_type == "folder" else split_virtual_path(result["path"])[0]
                self.notification_manager.broadcast_resource_event(
                    event=NotificationEvent.PASSWORD_UPDATED.value,
                    folder_path=folder_for_event,
                    resource_path=result["path"],
                    actor_username=session.username,
                    details=result,
                )

            elif command == Command.VERIFY_PASSWORD.value:
                res_type = payload.get("resource_type", "")
                target_path = path or ""
                pw = payload.get("password", "")
                result = self.file_manager.verify_resource_password(session, res_type, target_path, pw)
                self._send_ok(request_id, command, result, path=result["path"])

            elif command == Command.REMOVE_PASSWORD.value:
                res_type = payload.get("resource_type", "")
                target_path = path or ""
                pw = payload.get("password", "")
                result = self.file_manager.remove_password(session, res_type, target_path, pw)
                self._send_ok(request_id, command, result, path=result["path"])
                folder_for_event = result["path"] if res_type == "folder" else split_virtual_path(result["path"])[0]
                self.notification_manager.broadcast_resource_event(
                    event=NotificationEvent.PASSWORD_UPDATED.value,
                    folder_path=folder_for_event,
                    resource_path=result["path"],
                    actor_username=session.username,
                    details=result,
                )

            else:
                self._safe_send_error(request_id, command, ErrorCode.INVALID_COMMAND, f"Unknown command: {command}")

        except ResourcePasswordRequiredError as exc:
            self._safe_send_error(
                request_id,
                command,
                exc.error_code,
                str(exc),
                extra_payload={"resource_type": exc.resource_type, "resource_path": exc.resource_path},
            )
        except FileOperationError as exc:
            self._safe_send_error(request_id, command, exc.error_code, str(exc))
        except DuplicateResourceError as exc:
            self._safe_send_error(request_id, command, ErrorCode.DUPLICATE_USERNAME, str(exc))
        except AuthenticationError as exc:
            code = ErrorCode.AUTH_LOCKED if exc.locked else ErrorCode.INVALID_CREDENTIALS
            self._safe_send_error(request_id, command, code, str(exc))
        except ValueError as exc:
            msg_str = str(exc)
            code = ErrorCode.INVALID_USERNAME if "Username" in msg_str else ErrorCode.INVALID_PASSWORD
            self._safe_send_error(request_id, command, code, msg_str)
        except Exception as exc:
            self.logger.exception("Error processing command %s from %s: %s", command, self.client_addr_str, exc)
            self._safe_send_error(request_id, command, ErrorCode.INTERNAL_ERROR, "Internal server error")

        return True

    def _send_ok(
        self,
        request_id: str | None,
        command: str,
        payload: dict[str, Any],
        status_code: StatusCode = StatusCode.OK,
        path: str | None = None,
        transfer_id: str | None = None,
    ) -> None:
        resp = build_response(
            request_id=request_id,
            command=command,
            status_code=status_code,
            payload=payload,
            session_id=self._session.session_id if self._session else None,
            username=self._session.username if self._session else None,
            path=path,
            transfer_id=transfer_id,
        )
        self.send_control(resp)

    # ------------------------------------------------------------------
    # Upload & download handlers
    # ------------------------------------------------------------------

    def _handle_upload_command(
        self,
        session: UserSession,
        request_id: str | None,
        msg: dict[str, Any],
        payload: dict[str, Any],
    ) -> None:
        action = str(payload.get("action", "INIT")).upper()
        tid = msg.get("transfer_id") or payload.get("transfer_id")

        if action == "INIT":
            transfer = self.file_manager.init_upload(
                session=session,
                folder_path=payload.get("folder_path", "/"),
                filename=payload.get("filename", ""),
                file_size=payload.get("file_size", -1),
                sha256_hex=payload.get("sha256", ""),
                source_created_at=payload.get("source_created_at"),
                password=payload.get("password"),
                transfer_id=tid,
            )
            self._send_ok(
                request_id,
                Command.UPLOAD.value,
                {
                    "transfer_id": transfer.transfer_id,
                    "chunk_size": self.config.chunk_size,
                    "virtual_path": transfer.virtual_path,
                },
                status_code=StatusCode.READY,
                path=transfer.virtual_path,
                transfer_id=transfer.transfer_id,
            )
            return

        if action == "COMPLETE":
            if not tid:
                raise FileOperationError("transfer_id is required for UPLOAD COMPLETE", ErrorCode.INVALID_MESSAGE)
            meta = self.file_manager.complete_upload(session, tid)
            self.send_control(
                build_progress(
                    transfer_id=tid,
                    transfer_type="UPLOAD",
                    filename=meta["filename"],
                    bytes_transferred=meta["file_size"],
                    total_bytes=meta["file_size"],
                    status="COMPLETED",
                )
            )
            self._send_ok(
                request_id,
                Command.UPLOAD.value,
                {"file": meta},
                status_code=StatusCode.CREATED,
                path=meta["virtual_path"],
                transfer_id=tid,
            )
            self.notification_manager.notify_session(
                self,
                NotificationEvent.UPLOAD_COMPLETED.value,
                meta["virtual_path"],
                {"file": meta},
            )
            self.notification_manager.broadcast_resource_event(
                event=NotificationEvent.FILE_UPLOADED.value,
                folder_path=meta["folder_path"],
                resource_path=meta["virtual_path"],
                actor_username=session.username,
                details={"file": meta},
            )
            return

        if action == "CANCEL":
            if tid:
                self.file_manager.cancel_upload(tid)
            self._send_ok(request_id, Command.UPLOAD.value, {"cancelled": True}, transfer_id=tid)
            return

        raise FileOperationError(f"Unsupported UPLOAD action: {action}", ErrorCode.INVALID_MESSAGE)

    def _handle_binary_chunk(self, chunk: BinaryChunk) -> None:
        if self._session is None:
            self.logger.warning("Received binary chunk before authentication from %s", self.client_addr_str)
            return
        try:
            transfer = self.file_manager.write_upload_chunk(
                self._session,
                chunk.transfer_id,
                chunk.chunk_index,
                chunk.data,
            )
            self.send_control(
                build_progress(
                    transfer_id=transfer.transfer_id,
                    transfer_type="UPLOAD",
                    filename=transfer.filename,
                    bytes_transferred=transfer.bytes_received,
                    total_bytes=transfer.expected_size,
                    status="IN_PROGRESS",
                )
            )
        except FileOperationError as exc:
            self.file_manager.cancel_upload(chunk.transfer_id)
            self.send_control(
                build_progress(
                    transfer_id=chunk.transfer_id,
                    transfer_type="UPLOAD",
                    filename="unknown",
                    bytes_transferred=0,
                    total_bytes=0,
                    status="FAILED",
                    error_message=str(exc),
                )
            )
            self.notification_manager.notify_session(
                self,
                NotificationEvent.TRANSFER_FAILED.value,
                "",
                {"transfer_id": chunk.transfer_id, "error": str(exc)},
            )

    def _handle_download_command(
        self,
        session: UserSession,
        request_id: str | None,
        path: str | None,
        msg: dict[str, Any],
        payload: dict[str, Any],
    ) -> None:
        action = str(payload.get("action", "INIT")).upper()
        tid = msg.get("transfer_id") or payload.get("transfer_id") or generate_id()

        if action == "CANCEL":
            self._cancelled_downloads.add(tid)
            self._send_ok(request_id, Command.DOWNLOAD.value, {"cancelled": True}, transfer_id=tid)
            return

        target_path = path or ""
        meta, disk_path = self.file_manager.prepare_download(
            session,
            file_path=target_path,
            password=payload.get("password"),
        )
        self._send_ok(
            request_id,
            Command.DOWNLOAD.value,
            {
                "transfer_id": tid,
                "file": meta,
                "chunk_size": self.config.chunk_size,
            },
            status_code=StatusCode.OK,
            path=meta["virtual_path"],
            transfer_id=tid,
        )

        worker = threading.Thread(
            target=self._stream_download,
            args=(session, tid, meta, disk_path),
            name=f"Download-{tid[:8]}",
            daemon=True,
        )
        with self._threads_lock:
            self._transfer_threads.append(worker)
        worker.start()

    def _stream_download(
        self,
        session: UserSession,
        transfer_id: str,
        meta: dict[str, Any],
        disk_path: Path,
    ) -> None:
        total_size = int(meta["file_size"])
        sent_bytes = 0
        chunk_index = 0
        started = time.monotonic()

        try:
            with open(disk_path, "rb") as handle:
                while not self._stop_event.is_set():
                    if transfer_id in self._cancelled_downloads:
                        self.send_control(
                            build_progress(
                                transfer_id=transfer_id,
                                transfer_type="DOWNLOAD",
                                filename=meta["filename"],
                                bytes_transferred=sent_bytes,
                                total_bytes=total_size,
                                status="FAILED",
                                error_message="Download cancelled",
                            )
                        )
                        return

                    chunk = handle.read(self.config.chunk_size)
                    if not chunk:
                        break
                    send_binary_chunk(
                        self.sock,
                        transfer_id=transfer_id,
                        chunk_index=chunk_index,
                        data=chunk,
                        send_lock=self._send_lock,
                        max_message_size=self.config.max_message_size,
                        ssl_io_lock=self._ssl_io_lock,
                    )
                    sent_bytes += len(chunk)
                    chunk_index += 1
                    elapsed = max(0.001, time.monotonic() - started)
                    self.send_control(
                        build_progress(
                            transfer_id=transfer_id,
                            transfer_type="DOWNLOAD",
                            filename=meta["filename"],
                            bytes_transferred=sent_bytes,
                            total_bytes=total_size,
                            status="IN_PROGRESS",
                            speed_bps=sent_bytes / elapsed,
                        )
                    )

            if self._stop_event.is_set():
                return

            elapsed = max(0.001, time.monotonic() - started)
            self.send_control(
                build_progress(
                    transfer_id=transfer_id,
                    transfer_type="DOWNLOAD",
                    filename=meta["filename"],
                    bytes_transferred=sent_bytes,
                    total_bytes=total_size,
                    status="COMPLETED",
                    speed_bps=sent_bytes / elapsed,
                )
            )
            self.notification_manager.notify_session(
                self,
                NotificationEvent.DOWNLOAD_COMPLETED.value,
                meta["virtual_path"],
                {"file": meta, "transfer_id": transfer_id},
            )
            self.file_manager.db.log_activity(
                "DOWNLOAD", "SUCCESS", session.user_id, session.username, meta["virtual_path"],
                f"Size={sent_bytes}",
            )
            self.logger.info("Download completed '%s' (%d bytes) for '%s'", meta["virtual_path"], sent_bytes, session.username)
        except Exception as exc:
            self.logger.warning("Download interrupted for '%s': %s", meta["virtual_path"], exc)
            self.file_manager.db.log_activity(
                "DOWNLOAD", "FAILED", session.user_id, session.username, meta["virtual_path"],
                str(exc),
            )
            try:
                self.send_control(
                    build_progress(
                        transfer_id=transfer_id,
                        transfer_type="DOWNLOAD",
                        filename=meta["filename"],
                        bytes_transferred=sent_bytes,
                        total_bytes=total_size,
                        status="FAILED",
                        error_message=str(exc),
                    )
                )
            except OSError:
                pass
