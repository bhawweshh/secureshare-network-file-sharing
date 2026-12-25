# SecureShare Application-Layer Protocol Specification

## 1. Transport and Security Layer

- **Transport Protocol**: TCP (`socket.AF_INET`, `socket.SOCK_STREAM`) for reliable, ordered, byte-stream delivery.
- **Security Wrapper**: TLS 1.2 or higher (`ssl.PROTOCOL_TLS_SERVER` / `ssl.PROTOCOL_TLS_CLIENT`) with strict certificate verification (`ssl.CERT_REQUIRED`, `check_hostname=True`).

## 2. Wire Message Framing

Because TCP is a byte stream rather than a message-oriented protocol, a single `recv()` call may return a partial frame or multiple concatenated frames. SecureShare wraps every message in an **8-byte fixed big-endian header** followed by `payload_length` payload bytes:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Magic = b"SS" (2B)      |  Version (1B) | FrameType (1B)|
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Payload Length (4B, uint32 !I)           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  Payload Bytes (Payload Length bytes)         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- `Magic`: `0x53 0x53` (`b"SS"`). Rejects non-protocol traffic immediately.
- `Version`: `0x01` (matches JSON `"version": "1.0"`).
- `FrameType`:
  - `1` (`FRAME_TYPE_CONTROL_JSON`): UTF-8 encoded JSON object.
  - `2` (`FRAME_TYPE_BINARY_CHUNK`): Binary file transfer chunk.
- `Payload Length`: Unsigned 32-bit network-order integer validated against `max_message_size` (default 1,048,576 bytes).

### Binary Chunk Sub-Header (`FrameType = 2`)

```text
+--------------------+------------------------+-------------------+-------------------+
| transfer_id_len(1B)| transfer_id (UTF-8)    | chunk_index (4B!I)| raw file bytes    |
+--------------------+------------------------+-------------------+-------------------+
```

## 3. Control Message Envelope

All JSON control messages (`REQUEST`, `RESPONSE`, `NOTIFICATION`, `PROGRESS`) share a uniform schema:

```json
{
  "version": "1.0",
  "message_type": "REQUEST",
  "request_id": "a1b2c3d4...",
  "command": "LIST",
  "username": "demo_user1",
  "session_id": "9f8e7d6c...",
  "path": "/Documents",
  "transfer_id": null,
  "status_code": null,
  "error_code": null,
  "error_message": null,
  "timestamp": "2026-12-25T18:00:00Z",
  "payload": {}
}
```

## 4. Supported Commands

| Command | Direction | Auth Required | Payload Fields & Purpose |
|---|---|---|---|
| `CONNECT` | Client → Server | No | Handshake returning `protocol_version`, `chunk_size`, `max_file_size`, `max_message_size` |
| `REGISTER` | Client → Server | No | `username`, `password` → creates unique account (`201`) |
| `LOGIN` | Client → Server | No | `username`, `password` → returns `session_id`, `username`, `user_id` (`200`) |
| `LOGOUT` | Client → Server | Yes | Ends active `UserSession` (`200`) |
| `LIST` | Client → Server | Yes | `folder_path`, optional `password` → returns `folders` and `files` |
| `UPLOAD` | Client ↔ Server | Yes | `action` = `INIT` (`folder_path`, `filename`, `file_size`, `sha256`, `source_created_at`, optional `password`), `COMPLETE`, or `CANCEL` |
| `DOWNLOAD` | Client ↔ Server | Yes | `path`, `action` = `INIT` (optional `password`) or `CANCEL`; server streams `BINARY_CHUNK` frames |
| `SEARCH` | Client → Server | Yes | Optional `filename`, `file_type`, `uploader`, `min_size`, `max_size`, `date_from`, `date_to`, `folder_path` |
| `CREATE_FILE` | Client → Server | Yes | `folder_path`, `filename`, `content` (UTF-8, `""` for empty), optional `password` |
| `MKDIR` | Client → Server | Yes | `parent_path`, `name`, optional `password` |
| `MKDIR_RECURSIVE` | Client → Server | Yes | `target_path`, optional `password` (applied to leaf folder) |
| `DELETE_FILE` | Client → Server | Yes | `path`, optional `password` (owner only) |
| `DELETE_FOLDER` | Client → Server | Yes | `path`, `recursive` (bool), optional `password` (owner across subtree) |
| `GET_METADATA` | Client → Server | Yes | `path`, optional `password` → full file metadata including SHA-256 |
| `SET_PASSWORD` | Client → Server | Yes | `resource_type` (`file`/`folder`), `path`, `password`, optional `old_password` (owner only) |
| `VERIFY_PASSWORD` | Client → Server | Yes | `resource_type`, `path`, `password` → unlocks resource for current session |
| `REMOVE_PASSWORD` | Client → Server | Yes | `resource_type`, `path`, `password` (owner only) |
| `NOTIFICATION` | Server → Client | Session | Asynchronous event (`FILE_UPLOADED`, `FILE_CREATED`, `FILE_DELETED`, `FOLDER_CREATED`, `FOLDER_DELETED`, `UPLOAD_COMPLETED`, `DOWNLOAD_COMPLETED`, `TRANSFER_FAILED`, `PASSWORD_UPDATED`) |
| `PROGRESS` | Server → Client | Session | `transfer_type`, `filename`, `bytes_transferred`, `total_bytes`, `percent`, `speed_bps`, `status` |
| `PING` | Client → Server | No | Connectivity check → `{"pong": true, "server_time": "..."}` |
| `DISCONNECT` | Client → Server | No | Cleanly closes session and TCP socket |

## 5. Request & Response Examples

### Login Request / Response

```json
// Request
{
  "version": "1.0",
  "message_type": "REQUEST",
  "request_id": "1c0f8b...",
  "command": "LOGIN",
  "username": null,
  "session_id": null,
  "path": null,
  "transfer_id": null,
  "status_code": null,
  "error_code": null,
  "error_message": null,
  "timestamp": "2026-12-25T18:10:00Z",
  "payload": {"username": "demo_user1", "password": "<entered-secret>"}
}

// Response
{
  "version": "1.0",
  "message_type": "RESPONSE",
  "request_id": "1c0f8b...",
  "command": "LOGIN",
  "username": "demo_user1",
  "session_id": "84ab23...",
  "path": null,
  "transfer_id": null,
  "status_code": 200,
  "error_code": null,
  "error_message": null,
  "timestamp": "2026-12-25T18:10:00Z",
  "payload": {
    "session_id": "84ab23...",
    "username": "demo_user1",
    "user_id": 1,
    "connected_at": "2026-12-25T18:10:00Z"
  }
}
```

### Error Response Example (Protected Resource)

```json
{
  "version": "1.0",
  "message_type": "RESPONSE",
  "request_id": "99aa11...",
  "command": "GET_METADATA",
  "username": "demo_user2",
  "session_id": "55cd...",
  "path": null,
  "transfer_id": null,
  "status_code": 423,
  "error_code": "PASSWORD_REQUIRED",
  "error_message": "Password required to access protected folder: /Vault",
  "timestamp": "2026-12-25T18:12:00Z",
  "payload": {"resource_type": "folder", "resource_path": "/Vault"}
}
```

## 6. Status Codes and Error Codes

| Status Code | Meaning | Mapped Error Codes |
|---|---|---|
| `100` | `READY` | Server ready for upload binary chunks |
| `200` | `OK` | Request succeeded |
| `201` | `CREATED` | User, file, or folder created |
| `400` | `BAD_REQUEST` | `INVALID_MESSAGE`, `INVALID_COMMAND`, `INVALID_USERNAME`, `INVALID_PASSWORD`, `INVALID_PATH`, `CHECKSUM_MISMATCH`, `TRANSFER_INTERRUPTED` |
| `401` | `UNAUTHORIZED` | `AUTH_REQUIRED`, `INVALID_CREDENTIALS` |
| `403` | `FORBIDDEN` | `PATH_TRAVERSAL`, `ACCESS_DENIED` |
| `404` | `NOT_FOUND` | `NOT_FOUND` |
| `409` | `CONFLICT` | `DUPLICATE_USERNAME`, `ALREADY_EXISTS`, `FOLDER_NOT_EMPTY` |
| `413` | `PAYLOAD_TOO_LARGE` | `MESSAGE_TOO_LARGE`, `FILE_TOO_LARGE` |
| `423` | `LOCKED` | `PASSWORD_REQUIRED`, `WRONG_RESOURCE_PASSWORD` |
| `429` | `TOO_MANY_REQUESTS` | `AUTH_LOCKED` |
| `500` | `INTERNAL_ERROR` | `DATABASE_ERROR`, `STORAGE_ERROR` |
| `503` | `SERVER_BUSY` | `SERVER_BUSY` |

## 7. Binary Transfer & Asynchronous Notification Mechanisms

- **Upload**: Client sends `UPLOAD(INIT)` with `file_size` and precomputed `sha256` → Server returns `100 READY` and opens `storage/.tmp_uploads/<transfer_id>.part` → Client streams `BINARY_CHUNK` frames (`chunk_index = 0..k-1`; 0 chunks for empty files) → Server emits `PROGRESS` frames per chunk → Client sends `UPLOAD(COMPLETE)` → Server verifies size & SHA-256, atomically moves file with `os.replace`, inserts SQLite row, returns `201 CREATED`, and pushes `UPLOAD_COMPLETED` + broadcast `FILE_UPLOADED`.
- **Download**: Client registers `ActiveDownload` locally and sends `DOWNLOAD(INIT)` → Server validates ancestor + file passwords, returns `200 OK` with `file_size` and `sha256`, then spawns a worker thread streaming `BINARY_CHUNK` and `PROGRESS` frames → On `PROGRESS(COMPLETED)`, client verifies total bytes and SHA-256 against the server-supplied digest before atomically moving `.part` to the destination path.
- **Notifications**: Server `NotificationManager` inspects every active `UserSession`. If `is_path_accessible_without_prompt(session, folder_path)` is true, it transmits the `NOTIFICATION` frame under the handler's `_send_lock`, ensuring zero interference with active transfers or responses.
