"""Length-prefixed socket framing and application-layer protocol for SecureShare.

Wire Frame Layout (8-byte header + variable payload):
    +--------+---------+------------+----------------+
    | Magic  | Version | Frame Type | Payload Length |
    | 2 bytes| 1 byte  | 1 byte     | 4 bytes (!I)   |
    | b"SS"  | 0x01    | 1=JSON     | uint32         |
    |        |         | 2=BINARY   |                |
    +--------+---------+------------+----------------+

Control frames (Frame Type = 1) carry UTF-8 encoded JSON objects.
Binary frames (Frame Type = 2) carry:
    transfer_id_len (1B) | transfer_id (UTF-8) | chunk_index (4B !I) | raw_bytes
"""

from __future__ import annotations

import json
import select
import socket
import ssl
import struct
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any

from common.constants import (
    Command,
    ErrorCode,
    FRAME_HEADER_FORMAT,
    FRAME_HEADER_SIZE,
    FRAME_TYPE_BINARY_CHUNK,
    FRAME_TYPE_CONTROL_JSON,
    MSG_TYPE_NOTIFICATION,
    MSG_TYPE_PROGRESS,
    MSG_TYPE_REQUEST,
    MSG_TYPE_RESPONSE,
    PROTOCOL_MAGIC,
    PROTOCOL_VERSION,
    PROTOCOL_VERSION_BYTE,
    StatusCode,
)
from common.utilities import utc_now_iso


class ProtocolError(Exception):
    """Raised when an incoming frame or control message violates protocol rules."""

    def __init__(self, message: str, error_code: ErrorCode = ErrorCode.INVALID_MESSAGE) -> None:
        super().__init__(message)
        self.error_code = error_code


class MessageTooLargeError(ProtocolError):
    """Raised when a frame payload exceeds the configured maximum message size."""

    def __init__(self, length: int, limit: int) -> None:
        super().__init__(
            f"Frame payload length {length} exceeds limit {limit}",
            error_code=ErrorCode.MESSAGE_TOO_LARGE,
        )
        self.length = length
        self.limit = limit


class ConnectionClosedError(ConnectionError):
    """Raised when the remote peer closes the socket cleanly or unexpectedly."""


class IdleTimeoutError(TimeoutError):
    """Raised when a socket read times out at a frame boundary with zero bytes read."""


@dataclass(frozen=True)
class BinaryChunk:
    """Decoded binary file-transfer chunk."""

    transfer_id: str
    chunk_index: int
    data: bytes


def generate_id() -> str:
    """Generate a unique identifier for requests, sessions, and transfers."""
    return uuid.uuid4().hex


def build_request(
    command: Command | str,
    payload: dict[str, Any] | None = None,
    request_id: str | None = None,
    session_id: str | None = None,
    username: str | None = None,
    path: str | None = None,
    transfer_id: str | None = None,
) -> dict[str, Any]:
    """Construct a structured JSON control REQUEST message."""
    cmd_str = command.value if isinstance(command, Command) else str(command)
    return {
        "version": PROTOCOL_VERSION,
        "message_type": MSG_TYPE_REQUEST,
        "request_id": request_id or generate_id(),
        "command": cmd_str,
        "username": username,
        "session_id": session_id,
        "path": path,
        "transfer_id": transfer_id,
        "status_code": None,
        "error_code": None,
        "error_message": None,
        "timestamp": utc_now_iso(),
        "payload": payload if payload is not None else {},
    }


def build_response(
    request_id: str | None,
    command: Command | str,
    status_code: StatusCode | int = StatusCode.OK,
    payload: dict[str, Any] | None = None,
    error_code: ErrorCode | str | None = None,
    error_message: str | None = None,
    session_id: str | None = None,
    username: str | None = None,
    path: str | None = None,
    transfer_id: str | None = None,
) -> dict[str, Any]:
    """Construct a structured JSON control RESPONSE message."""
    cmd_str = command.value if isinstance(command, Command) else str(command)
    status_val = int(status_code)
    err_str = error_code.value if isinstance(error_code, ErrorCode) else error_code
    return {
        "version": PROTOCOL_VERSION,
        "message_type": MSG_TYPE_RESPONSE,
        "request_id": request_id,
        "command": cmd_str,
        "username": username,
        "session_id": session_id,
        "path": path,
        "transfer_id": transfer_id,
        "status_code": status_val,
        "error_code": err_str,
        "error_message": error_message,
        "timestamp": utc_now_iso(),
        "payload": payload if payload is not None else {},
    }


def build_notification(
    event: str,
    payload: dict[str, Any] | None = None,
    path: str | None = None,
    username: str | None = None,
) -> dict[str, Any]:
    """Construct a server-pushed asynchronous NOTIFICATION message."""
    body = dict(payload) if payload is not None else {}
    body["event"] = event
    return {
        "version": PROTOCOL_VERSION,
        "message_type": MSG_TYPE_NOTIFICATION,
        "request_id": generate_id(),
        "command": Command.NOTIFICATION.value,
        "username": username,
        "session_id": None,
        "path": path,
        "transfer_id": None,
        "status_code": int(StatusCode.OK),
        "error_code": None,
        "error_message": None,
        "timestamp": utc_now_iso(),
        "payload": body,
    }


def build_progress(
    transfer_id: str,
    transfer_type: str,
    filename: str,
    bytes_transferred: int,
    total_bytes: int,
    status: str = "IN_PROGRESS",
    speed_bps: float = 0.0,
    error_message: str | None = None,
) -> dict[str, Any]:
    """Construct a transfer PROGRESS control message."""
    percent = 100.0 if total_bytes == 0 else min(100.0, (bytes_transferred / total_bytes) * 100.0)
    return {
        "version": PROTOCOL_VERSION,
        "message_type": MSG_TYPE_PROGRESS,
        "request_id": generate_id(),
        "command": Command.PROGRESS.value,
        "username": None,
        "session_id": None,
        "path": None,
        "transfer_id": transfer_id,
        "status_code": int(StatusCode.OK) if status != "FAILED" else int(StatusCode.INTERNAL_ERROR),
        "error_code": ErrorCode.TRANSFER_INTERRUPTED.value if status == "FAILED" else None,
        "error_message": error_message,
        "timestamp": utc_now_iso(),
        "payload": {
            "transfer_type": transfer_type,
            "filename": filename,
            "bytes_transferred": bytes_transferred,
            "total_bytes": total_bytes,
            "percent": round(percent, 2),
            "speed_bps": round(speed_bps, 2),
            "status": status,
        },
    }


def encode_control_frame(message: dict[str, Any], max_message_size: int = 1048576) -> bytes:
    """Serialize a control message dict into a length-prefixed binary wire frame."""
    try:
        payload = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ProtocolError(f"Failed to serialize control message: {exc}") from exc
    if len(payload) > max_message_size:
        raise MessageTooLargeError(len(payload), max_message_size)
    header = struct.pack(
        FRAME_HEADER_FORMAT,
        PROTOCOL_MAGIC,
        PROTOCOL_VERSION_BYTE,
        FRAME_TYPE_CONTROL_JSON,
        len(payload),
    )
    return header + payload


def encode_binary_chunk_frame(
    transfer_id: str,
    chunk_index: int,
    data: bytes,
    max_message_size: int = 1048576,
) -> bytes:
    """Serialize a binary file-transfer chunk into a length-prefixed wire frame."""
    tid_bytes = transfer_id.encode("utf-8")
    if not (1 <= len(tid_bytes) <= 255):
        raise ProtocolError("transfer_id must be 1..255 UTF-8 bytes")
    if chunk_index < 0:
        raise ProtocolError("chunk_index must be non-negative")
    sub_header = struct.pack("!B", len(tid_bytes)) + tid_bytes + struct.pack("!I", chunk_index)
    payload_len = len(sub_header) + len(data)
    if payload_len > max_message_size:
        raise MessageTooLargeError(payload_len, max_message_size)
    header = struct.pack(
        FRAME_HEADER_FORMAT,
        PROTOCOL_MAGIC,
        PROTOCOL_VERSION_BYTE,
        FRAME_TYPE_BINARY_CHUNK,
        payload_len,
    )
    return header + sub_header + data


def send_raw_frame(
    sock: socket.socket,
    frame_bytes: bytes,
    send_lock: threading.Lock | None = None,
    ssl_io_lock: threading.Lock | None = None,
) -> None:
    """Send a complete wire frame atomically using frame and SSL I/O synchronization."""
    def _write_all() -> None:
        view = memoryview(frame_bytes)
        offset = 0
        total = len(frame_bytes)
        while offset < total:
            want_read = False
            want_write = False
            try:
                if ssl_io_lock is not None:
                    with ssl_io_lock:
                        sent = sock.send(view[offset:])
                else:
                    sent = sock.send(view[offset:])
                if sent == 0:
                    raise ConnectionClosedError("Socket send returned 0 bytes")
                offset += sent
            except ssl.SSLWantWriteError:
                want_write = True
            except ssl.SSLWantReadError:
                want_read = True
            except BlockingIOError:
                want_write = True

            try:
                if want_read:
                    select.select([sock], [], [], 0.05)
                elif want_write:
                    select.select([], [sock], [], 0.05)
            except (OSError, ValueError) as exc:
                raise ConnectionClosedError(f"Socket closed during write wait: {exc}") from exc

    if send_lock is not None:
        with send_lock:
            _write_all()
    else:
        _write_all()


def send_control_message(
    sock: socket.socket,
    message: dict[str, Any],
    send_lock: threading.Lock | None = None,
    max_message_size: int = 1048576,
    ssl_io_lock: threading.Lock | None = None,
) -> None:
    """Encode and transmit a JSON control frame safely."""
    frame = encode_control_frame(message, max_message_size=max_message_size)
    send_raw_frame(sock, frame, send_lock=send_lock, ssl_io_lock=ssl_io_lock)


def send_binary_chunk(
    sock: socket.socket,
    transfer_id: str,
    chunk_index: int,
    data: bytes,
    send_lock: threading.Lock | None = None,
    max_message_size: int = 1048576,
    ssl_io_lock: threading.Lock | None = None,
) -> None:
    """Encode and transmit a binary data chunk frame safely."""
    frame = encode_binary_chunk_frame(
        transfer_id=transfer_id,
        chunk_index=chunk_index,
        data=data,
        max_message_size=max_message_size,
    )
    send_raw_frame(sock, frame, send_lock=send_lock, ssl_io_lock=ssl_io_lock)


def recv_exact(
    sock: socket.socket,
    num_bytes: int,
    allow_idle_timeout: bool = False,
    ssl_io_lock: threading.Lock | None = None,
    idle_timeout: float = 1.5,
) -> bytes:
    """Read exactly ``num_bytes`` from a stream socket, handling partial reads and SSL locking.

    Raises:
        IdleTimeoutError: If ``allow_idle_timeout`` is True and a timeout occurs
            before any byte of the frame has been read.
        ConnectionClosedError: If the socket closes before ``num_bytes`` are read.
    """
    if num_bytes == 0:
        return b""
    chunks: list[bytes] = []
    remaining = num_bytes
    idle_start = time.monotonic()

    while remaining > 0:
        want_read = False
        want_write = False
        try:
            if ssl_io_lock is not None:
                with ssl_io_lock:
                    chunk = sock.recv(remaining)
            else:
                chunk = sock.recv(remaining)
        except ssl.SSLWantReadError:
            want_read = True
            chunk = None  # type: ignore[assignment]
        except ssl.SSLWantWriteError:
            want_write = True
            chunk = None  # type: ignore[assignment]
        except BlockingIOError:
            want_read = True
            chunk = None  # type: ignore[assignment]
        except (socket.timeout, TimeoutError) as exc:
            if allow_idle_timeout and remaining == num_bytes:
                raise IdleTimeoutError("Socket idle read timeout") from exc
            raise ConnectionClosedError(f"Socket timed out mid-frame ({exc})") from exc
        except OSError as exc:
            raise ConnectionClosedError(f"Socket read error: {exc}") from exc

        if want_read or want_write:
            if allow_idle_timeout and remaining == num_bytes and (time.monotonic() - idle_start) >= idle_timeout:
                raise IdleTimeoutError("Socket idle read timeout")
            try:
                if want_read:
                    select.select([sock], [], [], 0.05)
                else:
                    select.select([], [sock], [], 0.05)
            except (OSError, ValueError) as exc:
                raise ConnectionClosedError(f"Socket closed during read wait: {exc}") from exc
            continue

        if not chunk:
            raise ConnectionClosedError("Peer closed connection")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def decode_control_payload(payload: bytes) -> dict[str, Any]:
    """Decode and validate a JSON control payload."""
    try:
        obj = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"Malformed JSON control payload: {exc}") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("Control payload must decode to a JSON object")
    for required_key in ("version", "message_type", "command"):
        if required_key not in obj:
            raise ProtocolError(f"Missing required protocol field: {required_key}")
    if obj["version"] != PROTOCOL_VERSION:
        raise ProtocolError(f"Unsupported protocol version: {obj['version']!r}")
    if "payload" in obj and obj["payload"] is not None and not isinstance(obj["payload"], dict):
        raise ProtocolError("Protocol 'payload' field must be a JSON object")
    return obj


def decode_binary_chunk_payload(payload: bytes) -> BinaryChunk:
    """Decode a binary chunk payload into a ``BinaryChunk`` instance."""
    if len(payload) < 5:
        raise ProtocolError("Binary chunk payload too short")
    tid_len = payload[0]
    if tid_len == 0 or len(payload) < 1 + tid_len + 4:
        raise ProtocolError("Malformed binary chunk header")
    try:
        transfer_id = payload[1 : 1 + tid_len].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError(f"Invalid transfer_id encoding: {exc}") from exc
    (chunk_index,) = struct.unpack("!I", payload[1 + tid_len : 1 + tid_len + 4])
    data = payload[1 + tid_len + 4 :]
    return BinaryChunk(transfer_id=transfer_id, chunk_index=chunk_index, data=data)


def recv_frame(
    sock: socket.socket,
    max_message_size: int = 1048576,
    ssl_io_lock: threading.Lock | None = None,
    idle_timeout: float = 1.5,
) -> tuple[int, dict[str, Any] | BinaryChunk]:
    """Receive and decode one complete frame from a socket.

    Returns:
        Tuple of ``(frame_type, decoded_content)`` where ``decoded_content`` is
        a ``dict`` for ``FRAME_TYPE_CONTROL_JSON`` or a ``BinaryChunk`` for
        ``FRAME_TYPE_BINARY_CHUNK``.
    """
    header = recv_exact(
        sock,
        FRAME_HEADER_SIZE,
        allow_idle_timeout=True,
        ssl_io_lock=ssl_io_lock,
        idle_timeout=idle_timeout,
    )
    magic, version_byte, frame_type, payload_length = struct.unpack(FRAME_HEADER_FORMAT, header)

    if magic != PROTOCOL_MAGIC:
        raise ProtocolError(f"Invalid protocol magic bytes: {magic!r}")
    if version_byte != PROTOCOL_VERSION_BYTE:
        raise ProtocolError(f"Unsupported binary frame version: {version_byte}")
    if frame_type not in (FRAME_TYPE_CONTROL_JSON, FRAME_TYPE_BINARY_CHUNK):
        raise ProtocolError(f"Unknown frame type: {frame_type}")
    if payload_length > max_message_size:
        raise MessageTooLargeError(payload_length, max_message_size)

    payload = recv_exact(
        sock,
        payload_length,
        allow_idle_timeout=False,
        ssl_io_lock=ssl_io_lock,
        idle_timeout=idle_timeout,
    )
    if frame_type == FRAME_TYPE_CONTROL_JSON:
        return FRAME_TYPE_CONTROL_JSON, decode_control_payload(payload)
    return FRAME_TYPE_BINARY_CHUNK, decode_binary_chunk_payload(payload)
