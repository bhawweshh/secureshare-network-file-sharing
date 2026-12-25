# SecureShare Live Demonstration & Q&A Guide

## 1. Pre-Demo Preparation (Before Entering Room)

```powershell
cd "c:\Users\user\Downloads\24-12-2026\B205 Reassessment Brief\SecureShare"
python scripts/generate_certificates.py
python scripts/setup_demo.py
```

Create demo users `demo_user1`, `demo_user2`, `demo_user3` when prompted (or use `--generate` and note the printed passwords). Have a small sample file (e.g., `notes.txt` or a ~5 MB test file to show smooth progress bar movement) ready on your Desktop/Downloads.

## 2. Full 10-Minute Demonstration Timeline

| Time | Activity | Exact Commands / GUI Steps |
|---|---|---|
| 0:00–1:00 | Explain architecture & start server | Show folder structure (`server/`, `client/`, `common/`, `config/`). Run `python server/main.py` and point out TLS startup log on `127.0.0.1:9443`. |
| 1:00–2:00 | Connect 3 independent clients | Launch 3 terminals: `python client/main.py --title "Client 1"`, `Client 2`, `Client 3` (or `python scripts/run_demo.py`). Log in as `demo_user1`, `demo_user2`, `demo_user3`. |
| 2:00–3:00 | Upload & live progress | In Client 1, click **Upload File**, choose sample file (unprotected), watch **Transfer Progress** bar, bytes, %, speed, and status. |
| 3:00–4:00 | Metadata & search | Select uploaded file → click **View Metadata** (show size, type, source creation time vs upload time, uploader, SHA-256). Switch to **Search** tab in Client 2 and filter by filename, type, uploader, size, date. |
| 4:00–5:00 | Download & checksum verification | In Client 2, select search result → **Download File** → save locally → show `SHA-256 verified` confirmation and progress bar. |
| 5:00–6:00 | Nested files & folders | In Client 1, click **Create Nested Folders** → `/Documents/University/Networking`. Double-click into it → click **Create File** → `notes.txt`. Attempt duplicate name to show conflict rejection. |
| 6:00–7:00 | File & folder password protection | In Client 1, create folder `/Private` with password; upload/create a file inside `/Private`. In Client 2, attempt to open `/Private` or search for its file → denied / hidden until password entered via prompt. Also test wrong deletion by Client 2 (`ACCESS_DENIED`). |
| 7:00–8:00 | Real-time notifications | Watch Client 2 & 3 **Real-Time Notifications** panel auto-update as Client 1 uploads and deletes a public file without clicking Refresh. |
| 8:00–9:00 | Socket & protocol walkthrough | Show `common/protocol.py` (8-byte `SS` header, `CONTROL_JSON` vs `BINARY_CHUNK`, `_send_lock` + `_ssl_io_lock`). |
| 9:00–10:00 | Security, limitations, testing | Mention PBKDF2-HMAC-SHA256, TLS `CERT_REQUIRED`, access-control vs encryption-at-rest distinction, and `python -m unittest discover -s tests -v` (23 tests passing). |

## 3. Shortened 6-Minute Demo Sequence (Leaves 4 Minutes for Q&A)

1. **0:00–1:00**: Start server (`python server/main.py`) and launch 3 clients (`python scripts/run_demo.py`); log in `demo_user1..3`.
2. **1:00–2:30**: Client 1 creates `/Documents/University/Networking` recursively and uploads a file; Client 2 receives instant notification + auto-refresh.
3. **2:30–3:30**: Client 2 searches by uploader/type, views metadata, and downloads with SHA-256 verification.
4. **3:30–5:00**: Client 1 creates password-protected `/Vault` with a file; show Client 2 search hides it and folder access prompts for password; show Client 2 cannot delete Client 1's file.
5. **5:00–6:00**: Delete a public file in Client 1 (showing live deletion notification in Clients 2 & 3) and summarize `unittest` results.

## 4. Technical Q&A Preparation

1. **Socket Programming**: How do you ensure complete messages are received?
   - TCP is a byte stream, so `recv()` can return partial data. `recv_exact()` in `common/protocol.py` loops until the exact 8-byte header is read, unpacks `PayloadLength`, and loops again until all payload bytes arrive.
2. **TCP vs. UDP**: Why TCP instead of UDP?
   - File transfers and JSON commands require guaranteed, ordered, loss-free delivery and built-in congestion control, plus native TLS (`ssl` stdlib). UDP would require reimplementing reliability, ordering, and DTLS.
3. **Client-Server Architecture**: Why Client-Server over P2P?
   - A central server guarantees consistent SQLite metadata, persistent availability when uploaders disconnect, and centralized password/ownership enforcement without NAT traversal issues.
4. **Message Framing**: How do binary chunks and JSON notifications share one socket without corrupting each other?
   - Every frame begins with `!2sBBI` (`b"SS"`, version `1`, `FrameType` `1=JSON` or `2=BINARY`, `PayloadLength`). `_send_lock` serializes whole frames, and `ClientRecvLoop` routes frames by `FrameType` and `request_id`/`transfer_id`.
5. **Multithreading & OpenSSL Safety**: Why do you use both `_send_lock` and `_ssl_io_lock`?
   - Python's `ssl.SSLSocket` is not safe for simultaneous `SSL_read` and `SSL_write` across threads. Non-blocking sockets + `_ssl_io_lock` around single `recv()`/`send()` calls (released before `select.select()`) prevent OpenSSL state corruption without blocking writers during idle reads.
6. **File Transfer Chunks**: Why chunked I/O instead of `read()` all at once?
   - Reading in `chunk_size` (64 KB) bounds memory usage to O(chunk_size), enables live progress updates, and allows clean cancellation and `.part` temp cleanup.
7. **TLS**: How does certificate verification work?
   - `scripts/generate_certificates.py` creates an X.509 v3 cert with SAN entries (`DNS:localhost`, `IP:127.0.0.1`). Clients use `ssl.PROTOCOL_TLS_CLIENT` with `CERT_REQUIRED` and `check_hostname=True` against `trusted_cert_path`.
8. **Password Hashing**: How are user and resource passwords stored?
   - Using `hashlib.pbkdf2_hmac("sha256", ...)` with a 16-byte `secrets.token_bytes` salt, 200,000 default iterations, and `hmac.compare_digest()` constant-time verification. Plaintext passwords are never stored or logged.
9. **SQLite & Race Conditions**: How do you prevent two clients creating the same filename simultaneously?
   - SQLite runs in WAL mode with `PRAGMA foreign_keys = ON`. `DatabaseManager.write_transaction()` acquires a `threading.RLock` and executes `BEGIN IMMEDIATE`, combined with `UNIQUE(parent_id, name)` and `UNIQUE(folder_id, filename)` constraints plus cross-table checks.
10. **File Metadata**: How are source creation time and upload time distinguished?
    - Client reads `st_birthtime` (Windows/macOS; falls back to `st_mtime` on Linux) as `source_created_at`; server records `uploaded_at` independently when finalizing the upload.
11. **Real-Time Notifications**: How does the server notify Tkinter safely?
    - `NotificationManager` pushes `NOTIFICATION` frames over sockets to authorized sessions. Each client's background `ClientRecvLoop` places them in `NotificationHandler`'s thread-safe `queue.Queue`, which Tkinter polls safely on the main GUI thread via `root.after(60, ...)`.
12. **Error Handling**: What happens on interrupted upload or download?
    - Server `cleanup_session_uploads()` unlinks `.tmp_uploads/<tid>.part` on disconnect so no corrupt file enters storage or SQLite. Client deletes local `.part` and never overwrites destination files without explicit confirmation.
13. **Security Limitations**: What are the main limitations?
    - Files in `storage/` are protected by server access control rather than encrypted at rest; self-signed certificates require distributing `server.crt` to clients; thread-per-connection and SQLite write locking target small-to-medium concurrency rather than thousands of connections.
