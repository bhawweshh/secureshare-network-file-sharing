# SecureShare Network Communication Flows

All sequence diagrams below correspond directly to the implemented message flow between [client/network_client.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/client/network_client.py), [client/transfer_manager.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/client/transfer_manager.py), and [server/connection_handler.py](file:///C:/Users/user/Downloads/24-12-2026/B205%20Reassessment%20Brief/SecureShare/server/connection_handler.py).

## 1. Client Connection and Authentication

```mermaid
sequenceDiagram
    participant C as Client (NetworkClient)
    participant S as Server (SecureShareServer)
    participant DB as SQLite (users)

    C->>S: TCP SYN / TLS 1.2+ Handshake (CERT_REQUIRED + check_hostname)
    S-->>C: TLS Handshake Complete
    C->>S: CONTROL REQUEST (CONNECT)
    S-->>C: CONTROL RESPONSE 200 (protocol_version, chunk_size, max_file_size)
    opt New User
        C->>S: CONTROL REQUEST (REGISTER, username, password)
        S->>DB: PBKDF2-HMAC-SHA256 + INSERT users
        DB-->>S: User row created
        S-->>C: CONTROL RESPONSE 201 (user)
    end
    C->>S: CONTROL REQUEST (LOGIN, username, password)
    S->>DB: SELECT user + verify PBKDF2 + UPDATE last_login_at
    S-->>C: CONTROL RESPONSE 200 (session_id, username)
```

## 2. File Uploading

```mermaid
sequenceDiagram
    participant C as Client (TransferManager)
    participant S as Server (ConnectionHandler)
    participant FM as FileManager / Disk / SQLite
    participant O as Other Authorized Clients

    C->>C: Compute SHA-256 + source_created_at
    C->>S: REQUEST UPLOAD (action=INIT, folder_path, filename, file_size, sha256)
    S->>FM: Validate path, access, uniqueness, size; open .tmp_uploads/<tid>.part
    S-->>C: RESPONSE 100 READY (transfer_id, chunk_size)
    loop For each chunk_index = 0..N-1
        C->>S: BINARY_CHUNK (transfer_id, chunk_index, bytes)
        S->>FM: Write chunk + update SHA-256
        S-->>C: PROGRESS (IN_PROGRESS, bytes_transferred, total_bytes)
    end
    C->>S: REQUEST UPLOAD (action=COMPLETE, transfer_id)
    S->>FM: Verify size & SHA-256 -> os.replace(.part, dest) -> INSERT files
    S-->>C: PROGRESS (COMPLETED)
    S-->>C: RESPONSE 201 CREATED (file metadata)
    S-->>C: NOTIFICATION (UPLOAD_COMPLETED)
    S-->>O: NOTIFICATION (FILE_UPLOADED)
```

## 3. File Downloading

```mermaid
sequenceDiagram
    participant C as Client (TransferManager)
    participant S as Server (ConnectionHandler + Worker)
    participant FM as FileManager / Disk

    C->>C: Check dest does not exist; open local .part file; register ActiveDownload
    C->>S: REQUEST DOWNLOAD (action=INIT, path, optional password)
    S->>FM: Verify protected ancestors, file password, disk existence
    S-->>C: RESPONSE 200 OK (transfer_id, file metadata + sha256)
    loop Worker thread reads chunk_size bytes
        S-->>C: BINARY_CHUNK (transfer_id, chunk_index, bytes)
        C->>C: Write chunk to .part + update SHA-256 + UI progress
        S-->>C: PROGRESS (IN_PROGRESS, bytes_transferred, speed_bps)
    end
    S-->>C: PROGRESS (COMPLETED)
    S-->>C: NOTIFICATION (DOWNLOAD_COMPLETED)
    C->>C: Verify bytes_received == file_size & SHA-256 == server sha256
    C->>C: os.replace(.part, local_dest_path)
```

## 4. File Searching

```mermaid
sequenceDiagram
    participant C as Client
    participant S as ConnectionHandler
    participant FM as FileManager
    participant DB as SQLite

    C->>S: REQUEST SEARCH (filename, file_type, uploader, min_size, max_size, date_from, date_to, folder_path)
    S->>FM: search(session, filters)
    FM->>DB: Parameterized SELECT JOIN folders & resource_passwords
    DB-->>FM: Candidate file rows
    FM->>FM: Filter out rows with locked protected ancestor folders
    FM-->>S: Authorized results list
    S-->>C: RESPONSE 200 OK (results, count)
```

## 5. Password-Protected Resource Access

```mermaid
sequenceDiagram
    participant C as Client (GUI / NetworkClient)
    participant S as Server (FileManager)

    C->>S: REQUEST DOWNLOAD or LIST (path="/Vault/Sub/secret.txt")
    S->>S: Check protected ancestors & file protection
    S-->>C: RESPONSE 423 LOCKED (PASSWORD_REQUIRED, resource_type="folder", resource_path="/Vault")
    C->>C: Prompt user for password via masked dialog
    C->>S: REQUEST VERIFY_PASSWORD (resource_type="folder", path="/Vault", password)
    S->>S: AuthRateLimiter check + PBKDF2 compare_digest
    alt Wrong Password
        S-->>C: RESPONSE 423 LOCKED (WRONG_RESOURCE_PASSWORD)
    else Correct Password
        S->>S: Add folder_id to session.unlocked_folders
        S-->>C: RESPONSE 200 OK (unlocked=true)
        C->>S: Retry original LIST / DOWNLOAD
        S-->>C: RESPONSE 200 OK
    end
```

## 6. Real-Time Notifications

```mermaid
sequenceDiagram
    participant C1 as Client 1
    participant S as Server (NotificationManager)
    participant C2 as Client 2 (Authorized)
    participant C3 as Client 3 (Locked Folder Ununlocked)

    C1->>S: UPLOAD COMPLETE / CREATE_FILE / DELETE_FILE
    S->>S: Commit DB & disk change
    S->>S: Iterate connected clients
    S->>C2: NOTIFICATION (FILE_UPLOADED / FILE_DELETED) [folder accessible]
    Note over S,C3: Skipped if folder has locked protected ancestor not unlocked by C3
    C2->>C2: ClientRecvLoop -> NotificationHandler.Queue -> Tkinter after() refreshes listing
```

## 7. Recursive Folder Creation

```mermaid
sequenceDiagram
    participant C as Client
    participant S as ConnectionHandler
    participant DB as SQLite (BEGIN IMMEDIATE)
    participant FS as Storage Filesystem

    C->>S: REQUEST MKDIR_RECURSIVE (target_path="/Documents/University/Networking", optional password)
    S->>S: Validate path & access on any existing ancestor folders
    S->>DB: BEGIN IMMEDIATE -> check file/folder conflicts -> INSERT missing segments (+ resource_passwords on leaf)
    DB-->>S: Created folder rows
    S->>FS: mkdir(parents=True, exist_ok=True)
    S-->>C: RESPONSE 201 CREATED (created_folders)
    S-->>C: Broadcast NOTIFICATION (FOLDER_CREATED)
```

## 8. File Deletion

```mermaid
sequenceDiagram
    participant C1 as Client (Owner)
    participant C2 as Client (Other User)
    participant S as Server (FileManager)
    participant DB as SQLite / Disk

    C2->>S: REQUEST DELETE_FILE (path="/User1/notes.txt")
    S-->>C2: RESPONSE 403 FORBIDDEN (ACCESS_DENIED: owner only)

    C1->>S: REQUEST DELETE_FILE (path="/User1/notes.txt")
    S->>S: Verify ancestor access, ownership, and file password
    S->>DB: DELETE resource_passwords & files row + unlink disk file
    S-->>C1: RESPONSE 200 OK (deleted)
    S-->>C2: NOTIFICATION (FILE_DELETED)
```

## 9. Three-Client Concurrent Communication

```mermaid
sequenceDiagram
    participant C1 as demo_user1 (Thread 1)
    participant C2 as demo_user2 (Thread 2)
    participant C3 as demo_user3 (Thread 3)
    participant S as SecureShareServer (3 Handler Threads + SQLite WAL)

    par Concurrent Uploads & Operations
        C1->>S: UPLOAD concurrent_0.dat (Handler-1)
        C2->>S: UPLOAD concurrent_1.dat (Handler-2)
        C3->>S: UPLOAD concurrent_2.dat (Handler-3)
    end
    Note over S: Each handler writes to its own .tmp_uploads/<tid>.part and serializes metadata inserts via RLock + BEGIN IMMEDIATE
    S-->>C1: RESPONSE 201 + PROGRESS + NOTIFICATION
    S-->>C2: RESPONSE 201 + PROGRESS + NOTIFICATION
    S-->>C3: RESPONSE 201 + PROGRESS + NOTIFICATION
```
