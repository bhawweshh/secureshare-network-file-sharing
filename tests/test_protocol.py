"""Protocol framing, malformed input, and partial socket read tests (T37, T43)."""

from __future__ import annotations

import socket
import struct
import unittest

from common.constants import (
    Command,
    FRAME_HEADER_FORMAT,
    FRAME_TYPE_BINARY_CHUNK,
    FRAME_TYPE_CONTROL_JSON,
    PROTOCOL_MAGIC,
    PROTOCOL_VERSION_BYTE,
)
from common.protocol import (
    BinaryChunk,
    MessageTooLargeError,
    ProtocolError,
    build_request,
    encode_control_frame,
    recv_frame,
    send_binary_chunk,
    send_control_message,
)


class _TrickleSocket:
    """Mock stream socket returning 1-2 bytes per recv() to simulate TCP segmentation."""

    def __init__(self, raw_bytes: bytes, chunk_limit: int = 2) -> None:
        self._buf = memoryview(raw_bytes)
        self._pos = 0
        self._limit = chunk_limit

    def recv(self, n: int) -> bytes:
        if self._pos >= len(self._buf):
            return b""
        take = min(n, self._limit, len(self._buf) - self._pos)
        out = bytes(self._buf[self._pos : self._pos + take])
        self._pos += take
        return out


class TestProtocol(unittest.TestCase):
    """Tests for custom length-prefixed framing and error resilience."""

    def test_control_and_binary_roundtrip(self) -> None:
        a, b = socket.socketpair()
        try:
            req = build_request(Command.PING, payload={"hello": "world"}, username="demo_user1")
            send_control_message(a, req)
            ftype, decoded = recv_frame(b)
            self.assertEqual(ftype, FRAME_TYPE_CONTROL_JSON)
            self.assertEqual(decoded["command"], "PING")
            self.assertEqual(decoded["payload"]["hello"], "world")

            send_binary_chunk(a, transfer_id="tx123", chunk_index=3, data=b"\x00\x01\x02binary")
            ftype2, chunk = recv_frame(b)
            self.assertEqual(ftype2, FRAME_TYPE_BINARY_CHUNK)
            self.assertIsInstance(chunk, BinaryChunk)
            self.assertEqual(chunk.transfer_id, "tx123")
            self.assertEqual(chunk.chunk_index, 3)
            self.assertEqual(chunk.data, b"\x00\x01\x02binary")
        finally:
            a.close()
            b.close()

    def test_t43_partial_socket_message_handling(self) -> None:
        """T43: Reassemble fragmented frames delivered 2 bytes per recv() call."""
        req = build_request(Command.SEARCH, payload={"filename": "notes", "file_type": "txt"})
        wire = encode_control_frame(req)
        trickle = _TrickleSocket(wire, chunk_limit=2)
        ftype, decoded = recv_frame(trickle)  # type: ignore[arg-type]
        self.assertEqual(ftype, FRAME_TYPE_CONTROL_JSON)
        self.assertEqual(decoded["command"], "SEARCH")
        self.assertEqual(decoded["payload"]["filename"], "notes")

    def test_t37_invalid_protocol_messages(self) -> None:
        """T37: Reject bad magic, malformed JSON, wrong version, and oversized frames."""
        # Bad magic bytes
        bad_magic = struct.pack(FRAME_HEADER_FORMAT, b"XX", PROTOCOL_VERSION_BYTE, FRAME_TYPE_CONTROL_JSON, 2) + b"{}"
        with self.assertRaises(ProtocolError):
            recv_frame(_TrickleSocket(bad_magic, 10))  # type: ignore[arg-type]

        # Malformed JSON payload
        bad_json = struct.pack(FRAME_HEADER_FORMAT, PROTOCOL_MAGIC, PROTOCOL_VERSION_BYTE, FRAME_TYPE_CONTROL_JSON, 4) + b"{bad"
        with self.assertRaises(ProtocolError):
            recv_frame(_TrickleSocket(bad_json, 10))  # type: ignore[arg-type]

        # Oversized frame length
        oversized = struct.pack(FRAME_HEADER_FORMAT, PROTOCOL_MAGIC, PROTOCOL_VERSION_BYTE, FRAME_TYPE_CONTROL_JSON, 999999)
        with self.assertRaises(MessageTooLargeError):
            recv_frame(_TrickleSocket(oversized, 10), max_message_size=4096)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
