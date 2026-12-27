# SecureShare Automated Testing Report

## 1. Test Execution Environment

- **OS**: Windows (PowerShell 5.1)
- **Python**: Python 3.12.0
- **Test Runner**: `python -m unittest discover -s tests -v`
- **Isolation**: Every test suite creates an isolated temporary directory via `IsolatedTestCluster` ([tests/helpers.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/tests/helpers.py)) with ephemeral TCP port `0`, temporary self-signed TLS certificates, temporary SQLite database, and temporary storage/download folders.

## 2. Defects Identified and Corrective Actions During Testing

1. **Instant Transfer Cancellation Timing (`T36`)**:
   - *Issue*: On localhost, a 100 KB download finished in ~2 ms before `dl.done_event.wait(timeout=0.15)` returned `False`, so pre-set `cancel_event` was not evaluated before starting the request.
   - *Action*: Added upfront `cancel_event.is_set()` validation in [client/transfer_manager.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/client/transfer_manager.py) and updated `test_t35_t36_interrupted_upload_and_download_cleanup` to test real mid-stream socket disconnection during a 512 KB multi-chunk download.
2. **Concurrent OpenSSL `SSLSocket` Read/Write Race (`T07`, `T08`, `T32`)**:
   - *Issue*: Calling `ssl.SSLSocket.recv()` in the receiver thread simultaneously with `ssl.SSLSocket.sendall()` in a sender thread caused intermittent `ConnectionError: Peer closed connection` under Windows Python 3.12 OpenSSL.
   - *Action*: Switched connected TLS sockets to non-blocking mode and introduced orthogonal `_send_lock` (frame atomicity) and `_ssl_io_lock` (single `recv`/`send` serialization, released during `select.select` waits) across [common/protocol.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/common/protocol.py), [server/connection_handler.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/server/connection_handler.py), and [client/network_client.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/client/network_client.py).
3. **Server Shutdown Thread Join Race (`T40`)**:
   - *Issue*: `SecureShareServer.shutdown()` could call `handler.join()` before `handler.start()` completed, raising `RuntimeError`.
   - *Action*: Started handler threads inside `_handlers_lock` after checking `_stop_event` and guarded `handler.join()` with `handler.ident is not None` in [server/main.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/server/main.py).

## 3. Final Automated Test Results (After All Fixes)

Executed twice consecutively: **23 tests ran in 5.302s — OK (0 failures, 0 errors)**.

| Test ID | Scenario | Test Method | Expected Outcome | Actual Outcome | Status |
|---|---|---|---|---|---|
| T01 | Server startup | `test_t01_t02_t05_t06_startup_connection_and_auth` | Server binds ephemeral TLS port | Bound and accepted TLS connections | PASS |
| T02 | Client connection | `test_t01_t02_t05_t06_startup_connection_and_auth` | TLS client connects & receives CONNECT OK | Connected, `protocol_version == "1.0"` | PASS |
| T03 | User registration | `test_t03_t04_user_registration_and_duplicate_rejection` | Unique user persisted in SQLite | User row created | PASS |
| T04 | Duplicate username rejection | `test_t03_t04_user_registration_and_duplicate_rejection` | Exact & case-variant duplicates rejected | `DuplicateResourceError` raised | PASS |
| T05 | Valid login | `test_t01_t02_t05_t06_startup_connection_and_auth` | Valid credentials return `session_id` | Authenticated session returned | PASS |
| T06 | Invalid login rejection | `test_t01_t02_t05_t06_startup_connection_and_auth` | Wrong password rejected | `INVALID_CREDENTIALS` raised | PASS |
| T07 | Three simultaneous client connections | `test_t07_t39_three_simultaneous_clients_and_concurrent_uploads` | 3 clients stay connected concurrently | `active_client_count() == 3` | PASS |
| T08 | File upload | `test_t08_t09_t10_upload_download_checksum` | ~46 KB multi-chunk upload succeeds | Stored and indexed accurately | PASS |
| T09 | File download | `test_t08_t09_t10_upload_download_checksum` | Multi-chunk download writes exact bytes | Bytes match original payload; overwrite guard verified | PASS |
| T10 | File checksum verification | `test_t08_t09_t10_upload_download_checksum` | Client/server verify SHA-256; mismatch rejected | Valid SHA-256 matches; bad SHA-256 gives `CHECKSUM_MISMATCH` | PASS |
| T11 | Duplicate filename rejection | `test_t11_t12_duplicate_and_cross_folder_filenames` | Duplicate in same folder rejected | `ALREADY_EXISTS` raised | PASS |
| T12 | Identical filenames in different folders | `test_t11_t12_duplicate_and_cross_folder_filenames` | Same name allowed in `/FolderA` and `/FolderB` | Both stored cleanly | PASS |
| T13 | File metadata generation | `test_t13_t38_metadata_and_persistence_after_restart` | Size, type, source time, uploader saved | All 4 mandatory + extra fields verified | PASS |
| T14 | Filename search | `test_t14_t15_t16_t17_t18_search_filters` | Partial case-insensitive match (`REPORT`) | Matched `network_report.pdf` | PASS |
| T15 | File-type search | `test_t14_t15_t16_t17_t18_search_filters` | Filter by `file_type="txt"` | Matched `summary.txt` | PASS |
| T16 | Uploader search | `test_t14_t15_t16_t17_t18_search_filters` | Filter by `uploader="demo_user2"` | Matched `demo_user2` file | PASS |
| T17 | File-size search | `test_t14_t15_t16_t17_t18_search_filters` | Filter `min_size=200, max_size=1000` | Matched 500-byte PDF only | PASS |
| T18 | Creation-date search | `test_t14_t15_t16_t17_t18_search_filters` | Filter `date_from` / `date_to` | Returned both matching files | PASS |
| T19 | Folder creation | `test_t19_t20_t21_t22_t23_folders_files_and_deletion` | Single folder creation succeeds | Folder created and listed | PASS |
| T20 | Recursive folder creation | `test_t19_t20_t21_t22_t23_folders_files_and_deletion` | `/Documents/University/Networking` created | 3 nested folders created | PASS |
| T21 | File creation | `test_t19_t20_t21_t22_t23_folders_files_and_deletion` | Create `notes.txt` inside nested folder | Created and listed | PASS |
| T22 | File deletion | `test_t19_t20_t21_t22_t23_folders_files_and_deletion` | Delete file removes DB & disk copy | Removed from search and storage | PASS |
| T23 | Recursive folder deletion | `test_t19_t20_t21_t22_t23_folders_files_and_deletion` | Non-recursive rejected; `recursive=True` deletes tree | `FOLDER_NOT_EMPTY` then 3 folders + 1 file deleted | PASS |
| T24 | Password-protected file creation | `test_t24_t25_t26_file_password_protection` | Upload with password marks resource protected | Password hash persisted | PASS |
| T25 | Correct file password | `test_t24_t25_t26_file_password_protection` | Download with correct password succeeds | Exact bytes downloaded | PASS |
| T26 | Incorrect file password | `test_t24_t25_t26_file_password_protection` | Download with wrong password rejected | `WRONG_RESOURCE_PASSWORD` raised | PASS |
| T27 | Password-protected folder creation | `test_t27_t28_t44_folder_protection_inheritance_and_metadata_hiding` | Protected `/Vault` created | Access blocked without unlock | PASS |
| T28 | Inherited folder protection | `test_t27_t28_t44_folder_protection_inheritance_and_metadata_hiding` | `/Vault/Sub` & files blocked until `/Vault` unlocked | `PASSWORD_REQUIRED`, then accessible after unlock | PASS |
| T29 | Unauthorised deletion prevention | `test_t29_unauthorised_deletion_prevention` | Non-owner cannot delete file or folder | `ACCESS_DENIED` raised | PASS |
| T30 | Real-time file addition notification | `test_t30_t31_realtime_notifications` | Client 2 receives `FILE_UPLOADED` push | Event delivered within 3s | PASS |
| T31 | Real-time file deletion notification | `test_t30_t31_realtime_notifications` | Client 2 receives `FILE_DELETED` push | Event delivered within 3s | PASS |
| T32 | Upload progress reporting | `test_t32_t33_progress_reporting` | Progressive `IN_PROGRESS` and `COMPLETED` events | Observed progressive bytes and 100% | PASS |
| T33 | Download progress reporting | `test_t32_t33_progress_reporting` | Progressive `IN_PROGRESS` and `COMPLETED` events | Observed progressive bytes and 20,000 B | PASS |
| T34 | Path traversal rejection | `test_t34_path_traversal_rejection` | Reject `../`, `C:\`, null byte, symlink escapes | `PATH_TRAVERSAL` / `PathValidationError` raised | PASS |
| T35 | Interrupted upload handling | `test_t35_t36_interrupted_upload_and_download_cleanup` | Disconnect mid-upload removes `.part` & no DB row | Zero `.part` files and empty listing | PASS |
| T36 | Interrupted download handling | `test_t35_t36_interrupted_upload_and_download_cleanup` | Disconnect mid-download cleans `.part` & avoids final file | Destination absent, zero `.part` files | PASS |
| T37 | Invalid protocol message handling | `test_t37_invalid_protocol_messages` | Bad magic, invalid JSON, oversized frame rejected | `ProtocolError` / `MessageTooLargeError` raised | PASS |
| T38 | Database persistence after restart | `test_t13_t38_metadata_and_persistence_after_restart` & `test_t38_end_to_end_server_restart_persistence` | Users, folders, files survive server restart | Re-login & download succeeded after restart | PASS |
| T39 | Concurrent upload operations | `test_t07_t39_three_simultaneous_clients_and_concurrent_uploads` | 3 parallel uploads succeed with barrier sync | All 3 files intact | PASS |
| T40 | Graceful server shutdown | `test_t40_graceful_server_shutdown` | Server shutdown closes active clients cleanly | Client disconnected cleanly | PASS |
| T41 | TLS certificate verification | `test_t41_tls_certificate_verification` | Trusted cert connects; untrusted cert rejected | `ssl.SSLError` on wrong cert | PASS |
| T42 | Concurrent duplicate resource creation | `test_t42_concurrent_duplicate_resource_creation` | 3 racing threads create same folder | Exactly 1 success, 2 `ALREADY_EXISTS` | PASS |
| T43 | Partial socket message handling | `test_t43_partial_socket_message_handling` | 2-byte `recv()` chunks reassembled | Full frame decoded accurately | PASS |
| T44 | Protected metadata disclosure prevention | `test_t27_t28_t44_folder_protection_inheritance_and_metadata_hiding` | Locked folder files hidden from search, metadata, notifications | Search empty, `GET_METADATA` denied, no notification leak | PASS |
| T45 | Empty file transfer | `test_t45_empty_file_transfer` | 0-byte upload and download succeed | 0 bytes & valid SHA-256 verified | PASS |

## 4. Verification Scope & GUI Checks

- **Headless / Automated Coverage**: All protocol framing, TLS, SQLite, concurrency, access-control, upload/download, search, and notification behaviours were executed and verified end-to-end via `unittest`.
- **Live 3-Client Tkinter GUI Verification**: Executed a live `SecureShareServer` with three concurrent `SecureShareGUI` windows (`demo_user1`, `demo_user2`, `demo_user3`) performing login, recursive folder creation, chunked upload with live progress, multi-criteria search, protected-folder isolation, SHA-256-verified download, and real-time addition/deletion notifications. Visual screenshot inspection identified bottom-panel clipping at `1366x768` screen resolution, which was corrected in [client/gui.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/client/gui.py) (`1040x660` default geometry and bounded Treeview heights) and re-verified across all four GUI screenshots. Interactive OS native file-picker dialogs (`askopenfilename`, `asksaveasfilename`) should still be clicked through once manually before live presentation.
