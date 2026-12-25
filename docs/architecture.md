# SecureShare System Architecture

## 1. Architecture Overview

SecureShare is a modular **client-server** network file-sharing system built using Python 3.12 standard libraries (`socket`, `ssl`, `threading`, `sqlite3`, `hashlib`, `secrets`, `hmac`, `json`, `struct`, `logging`, and `tkinter`). A central multi-threaded server manages authentication, persistent metadata in SQLite, server-controlled file storage, access-control checks, and real-time event broadcasting. Multiple independent Tkinter client applications connect over TLS-encrypted TCP sockets to browse folders, upload and download files in chunks, search metadata, protect resources with passwords, and receive server-pushed notifications.

## 2. Client-Server Architecture Diagram

```mermaid
flowchart LR
    subgraph Clients["Independent Client Instances (3+ Concurrent)"]
        C1["Client 1 (Tkinter GUI)\nNetworkClient + TransferManager"]
        C2["Client 2 (Tkinter GUI)\nNetworkClient + TransferManager"]
        C3["Client 3 (Tkinter GUI)\nNetworkClient + TransferManager"]
    end

    subgraph Server["SecureShare Central Server (TLS/TCP :9443)"]
        AL["Accept Loop Thread\n(ssl.PROTOCOL_TLS_SERVER)"]
        CH["ClientConnectionHandler Threads\n(1 thread per client + download workers)"]
        UM["UserManager\n(PBKDF2 + Sessions + Rate Limiter)"]
        FM["FileManager\n(Chunked I/O + Traversal & Password Guards)"]
        NM["NotificationManager\n(Authorized Event Broadcaster)"]
        DB["DatabaseManager\n(Thread-Safe SQLite WAL)"]
        FS["Server Storage Root\n(storage/ + .tmp_uploads/)"]
    end

    C1 <-->|"TLS 1.2+ / Custom Framed TCP"| AL
    C2 <-->|"TLS 1.2+ / Custom Framed TCP"| AL
    C3 <-->|"TLS 1.2+ / Custom Framed TCP"| AL

    AL --> CH
    CH --> UM
    CH --> FM
    CH --> NM
    UM --> DB
    FM --> DB
    FM --> FS
    NM --> FM
```

## 3. Component Descriptions

| Layer | Module | Responsibility |
|---|---|---|
| Shared Protocol | [common/protocol.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/common/protocol.py) | 8-byte binary framing, partial read/write loops (`recv_exact`, `send_raw_frame`), JSON & binary chunk codecs, SSL I/O locking |
| Shared Constants | [common/constants.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/common/constants.py) | Wire magic/version, `Command`, `StatusCode`, `ErrorCode`, `NotificationEvent` enums |
| Configuration | [common/config.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/common/config.py) | JSON config loading, validation, and path resolution for server and client |
| Utilities | [common/utilities.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/common/utilities.py) | Virtual path normalization, traversal/symlink checks, SHA-256 streaming, source birthtime extraction, rotating logs |
| Server Entry | [server/main.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/server/main.py) | TCP bind/listen, TLS handshake, connection limit enforcement, graceful shutdown |
| Connection Handler | [server/connection_handler.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/server/connection_handler.py) | Per-client receive loop, command routing, download worker threads, disconnect cleanup |
| Database Layer | [server/database.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/server/database.py) | SQLite schema, `BEGIN IMMEDIATE` transactions, parameterized queries, search, activity log |
| User Manager | [server/user_manager.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/server/user_manager.py) | Registration, login, logout, active `UserSession` registry, resource unlock invalidation |
| File Manager | [server/file_manager.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/server/file_manager.py) | Folder/file CRUD, chunked staging, SHA-256 checks, search filtering, inherited password rules |
| Notifications | [server/notification_manager.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/server/notification_manager.py) | Pushes `NOTIFICATION` frames only to sessions authorized to view the target folder |
| Security | [server/security.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/server/security.py) | PBKDF2-HMAC-SHA256 hashing, `hmac.compare_digest`, `AuthRateLimiter`, TLS contexts |
| Client Network | [client/network_client.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/client/network_client.py) | TLS client socket, background `_recv_loop`, `request_id` correlation, download chunk routing |
| Transfer Manager | [client/transfer_manager.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/client/transfer_manager.py) | Chunked upload/download orchestration, SHA-256 verification, overwrite guard, `.part` cleanup |
| Notification Queue | [client/notification_handler.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/client/notification_handler.py) | Thread-safe `queue.Queue` bridging receiver thread events to Tkinter UI |
| Client GUI | [client/gui.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/client/gui.py) | Login/connect screen, file browser, search tab, metadata dialog, progress bar, notification log |

## 4. Database Integration and Schema Diagram

SQLite is configured in WAL mode (`PRAGMA journal_mode = WAL`) with `PRAGMA foreign_keys = ON`. Write operations run under `DatabaseManager.write_transaction()`, which acquires a Python `threading.RLock` and executes `BEGIN IMMEDIATE` to serialize concurrent writes cleanly and eliminate name-collision race conditions.

```mermaid
erDiagram
    users ||--o{ folders : "owns"
    users ||--o{ files : "uploads"
    users ||--o{ resource_passwords : "sets"
    users ||--o{ activity_logs : "performs"
    folders ||--o{ folders : "contains"
    folders ||--o{ files : "stores"

    users {
        INTEGER id PK
        TEXT username UK
        TEXT password_hash
        TEXT salt
        INTEGER iterations
        TEXT created_at
        TEXT last_login_at
    }

    folders {
        INTEGER id PK
        TEXT name
        INTEGER parent_id FK
        TEXT virtual_path UK
        INTEGER owner_id FK
        TEXT created_at
    }

    files {
        TEXT id PK
        TEXT filename
        INTEGER folder_id FK
        TEXT virtual_path UK
        TEXT relative_storage_path UK
        INTEGER file_size
        TEXT file_type
        TEXT source_created_at
        TEXT uploaded_at
        TEXT modified_at
        TEXT sha256
        INTEGER uploader_id FK
        TEXT uploader_username
    }

    resource_passwords {
        INTEGER id PK
        TEXT resource_type
        TEXT resource_id
        TEXT password_hash
        TEXT salt
        INTEGER iterations
        INTEGER set_by_user_id FK
        TEXT created_at
        TEXT updated_at
    }

    activity_logs {
        INTEGER id PK
        TEXT timestamp
        INTEGER user_id FK
        TEXT username
        TEXT action
        TEXT resource_path
        TEXT status
        TEXT details
    }
```

## 5. Threading and Socket Synchronization Model

1. **Server Accept Thread (`AcceptLoop`)**: Accepts incoming TCP connections, checks `max_connections`, completes TLS handshake (`ssl_context.wrap_socket`), and spawns a `ClientConnectionHandler` thread.
2. **Per-Client Handler Thread (`ClientConnectionHandler`)**: Switches the TLS socket to non-blocking mode and runs `recv_frame()`. Because OpenSSL `SSLSocket` objects are not safe for concurrent `SSL_read` and `SSL_write` calls from different threads, all socket operations use two orthogonal locks:
   - `_send_lock`: Held across an entire frame (`encode` + `send_raw_frame`) so frames from concurrent writers (responses, download chunks, notifications) never interleave.
   - `_ssl_io_lock`: Held only around individual non-blocking `sock.recv()` / `sock.send()` calls and released before `select.select()` waits, preventing read/write deadlocks while keeping OpenSSL state safe.
3. **Download Worker Threads (`Download-<id>`)**: Spawned when serving a file download so the handler's receive loop remains responsive to `PING`, `CANCEL`, and `DISCONNECT`.
4. **Client Receiver Thread (`ClientRecvLoop`) & Tkinter Main Thread**: `_recv_loop` routes `RESPONSE` frames to waiting `threading.Event` handles, `BINARY_CHUNK` frames to active `.part` download writers, and `NOTIFICATION` frames into `NotificationHandler`'s `queue.Queue`. Tkinter polls the local queue every 60 ms via `root.after()`.

## 6. Storage Architecture

- All server-stored files live beneath `storage_dir` (`storage/` by default), mirroring the virtual hierarchy.
- Incoming uploads stream sequentially in `chunk_size` (64 KB) chunks into `storage/.tmp_uploads/<transfer_id>.part` without loading large files into RAM.
- Only after byte count and SHA-256 verification succeed does `os.replace()` atomically move the file into its final directory and insert the SQLite metadata row.
- If a transfer fails, is cancelled, or the client disconnects mid-upload, `cleanup_session_uploads()` unlinks the `.part` file.
- Every virtual path passes `normalize_virtual_path()` and `safe_resolve_storage_path()`, rejecting `..`, backslashes, drive prefixes, null bytes, Windows reserved names, and symlinks.

## 7. Security Architecture

- **Transport Security**: TLS 1.2+ (`ssl.PROTOCOL_TLS_SERVER` / `ssl.PROTOCOL_TLS_CLIENT`) with `CERT_REQUIRED` and `check_hostname=True` using an X.509 v3 certificate containing Subject Alternative Names (`DNS:localhost`, `IP:127.0.0.1`, and optional LAN IPs).
- **Password Storage**: Both user accounts and protected files/folders use PBKDF2-HMAC-SHA256 with a 16-byte `secrets.token_bytes` salt, configurable iterations (default `200000`), and `hmac.compare_digest` verification.
- **Brute-Force Mitigation**: `AuthRateLimiter` tracks failed login and resource-password attempts and enforces temporary lockouts.
- **Access Control vs. Encryption at Rest**: File and folder passwords enforce **server-mediated access control** (authentication and authorization checks before listing, metadata retrieval, search disclosure, download, or deletion). Stored file contents in `storage/` are **not encrypted at rest** on the server filesystem; transport confidentiality is provided by TLS.
