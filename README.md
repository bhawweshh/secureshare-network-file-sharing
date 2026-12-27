# SecureShare – Network File Sharing System

SecureShare is a TLS-encrypted, multi-threaded client-server network file-sharing application implemented in Python 3.12 using native TCP sockets, a custom length-prefixed binary/JSON application protocol, SQLite persistence, PBKDF2-HMAC-SHA256 authentication and access control, server-pushed real-time notifications, and a Tkinter GUI.

## Key Features

- **Native TCP + TLS 1.2+ Networking**: Length-prefixed 8-byte binary framing (`SS` magic, version, frame type, payload length) handling partial reads/writes and safe bidirectional multiplexing.
- **Multi-User Concurrency**: Dedicated server threads per client, SQLite WAL with `BEGIN IMMEDIATE` write transactions, supporting 3+ simultaneous clients safely.
- **Chunked File Transfers & Integrity**: 64 KB chunked upload/download with `.part` staging, atomic `os.replace`, live byte/speed progress, and end-to-end SHA-256 verification.
- **Metadata & Search**: Tracks file size, file type, source creation time (`source_created_at`), server upload time (`uploaded_at`), uploader username, and SHA-256; searchable by filename, type, uploader, size range, date range, and folder scope.
- **Recursive File & Folder Management**: Create files, empty files, folders, nested folders (`MKDIR_RECURSIVE`), and delete files/folders (including confirmed recursive deletion) with per-folder uniqueness across files and subfolders.
- **Password Protection & Security**: PBKDF2-HMAC-SHA256 salted hashes for user accounts and protected files/folders, recursive ancestor folder protection, rate limiting, path traversal & symlink guards, owner-only deletion/password management, and strict TLS certificate verification.
- **Real-Time Notifications**: Server-pushed asynchronous notifications (`FILE_UPLOADED`, `FILE_CREATED`, `FILE_DELETED`, `FOLDER_CREATED`, `FOLDER_DELETED`, `UPLOAD_COMPLETED`, `DOWNLOAD_COMPLETED`, `PASSWORD_UPDATED`) with automatic folder listing updates and protected-folder privacy filtering.

## Project Structure

```text
SecureShare/
├── server/          # Central TLS server, connection handler, SQLite DB, file/user/notification managers
├── client/          # NetworkClient, TransferManager, NotificationHandler, Tkinter GUI
├── common/          # Custom framing protocol, constants, JSON config loader, path/hash/log utilities
├── config/          # server_config.json & client_config.json
├── scripts/         # generate_certificates.py, setup_demo.py, run_demo.py
├── tests/           # Automated unittest suite (T01-T45)
└── docs/            # Architecture, protocol spec, flow diagrams, protocol analysis, guides, test report
```

## Quick Start

1. **Generate TLS certificate and key**:
   ```powershell
   python scripts/generate_certificates.py
   ```
2. **Initialise database and provision `demo_user1`, `demo_user2`, `demo_user3`**:
   ```powershell
   python scripts/setup_demo.py
   ```
3. **Start the server**:
   ```powershell
   python server/main.py
   ```
4. **Launch three independent client GUIs** (in separate terminals, or run `python scripts/run_demo.py`):
   ```powershell
   python client/main.py --title "Client 1"
   python client/main.py --title "Client 2"
   python client/main.py --title "Client 3"
   ```

## Automated Testing

```powershell
python -m unittest discover -s tests -v
```

All 23 automated test methods (covering test scenarios `T01`–`T45`) pass in isolated temporary environments. See [docs/testing_report.md](docs/testing_report.md), [ASSESSMENT_CHECKLIST.md](ASSESSMENT_CHECKLIST.md), and the captured logs under [screenshots/](screenshots/).

## Screenshots & Live Verification Evidence

| Screenshot / Log | Description |
|---|---|
| [01_login_screen.png](screenshots/01_login_screen.png) | TLS login & connection screen (`demo_user1`) |
| [02_client1_upload_in_progress.png](screenshots/02_client1_upload_in_progress.png) | Active chunked upload (`912.00 KB / 1.95 MB`, `45.6%`, `IN_PROGRESS`) |
| [03_client1_upload_completed.png](screenshots/03_client1_upload_completed.png) | Upload completed (`100.0%`, `COMPLETED`) with real-time notifications |
| [04_file_metadata_dialog.png](screenshots/04_file_metadata_dialog.png) | File metadata dialog (size, type, source/upload timestamps, uploader, SHA-256) |
| [05_client2_search_results.png](screenshots/05_client2_search_results.png) | Search tab results on Client 2 (locked `/PrivateVault` hidden) |
| [06_client2_download_in_progress.png](screenshots/06_client2_download_in_progress.png) | Active chunked download on Client 2 (`912.00 KB / 1.95 MB`, `45.6%`, `IN_PROGRESS`) |
| [07_client2_download_completed.png](screenshots/07_client2_download_completed.png) | Download completed (`100.0%`, `COMPLETED`, SHA-256 verified) |
| [08_client3_realtime_notifications.png](screenshots/08_client3_realtime_notifications.png) | Client 3 listing (`Public`/`Protected` badges) & live create/delete notifications |
| [live_verification_log.txt](screenshots/live_verification_log.txt) | Step-by-step live run log and SHA-256 verification |
| [unittest_output.txt](screenshots/unittest_output.txt) | Full `unittest` suite output (23/23 passing) |

## Documentation

- [System Architecture & DB Schema](docs/architecture.md)
- [Protocol Specification](docs/protocol_specification.md)
- [Network Communication Flows](docs/communication_flow.md)
- [Protocol & Architecture Analysis](docs/protocol_analysis.md)
- [Installation Guide](docs/installation_guide.md)
- [User Guide](docs/user_guide.md)
- [Testing Report](docs/testing_report.md)
- [Live Demonstration & Q&A Guide](docs/demo_guide.md)

## Security Scope & Known Limitations

- Resource passwords enforce server-mediated access control; stored files on server disk (`storage/`) are **not encrypted at rest**.
- Self-signed certificates require copying `certificates/server.crt` to client hosts for strict `CERT_REQUIRED` verification; for LAN demos, regenerate with `--ip <LAN_IP>`.
- Linux filesystems lacking `st_birthtime` fall back to `st_mtime` for `source_created_at`.

## Private GitHub Submission Instructions

1. Create a **private** repository on GitHub (do **not** initialize with README or `.gitignore`).
2. Link and push from inside `SecureShare/`:
   ```powershell
   git remote add origin https://github.com/<your-username>/<private-repo>.git
   git branch -M main
   git push -u origin main
   ```
3. In GitHub **Settings → Collaborators**, invite your professor's GitHub username so only you and the professor have access. Do not make commits after the submission deadline.
