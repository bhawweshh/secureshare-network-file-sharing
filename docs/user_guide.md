# SecureShare User Guide

## 1. Connecting, Registering, and Logging In

1. Launch the GUI (`python client/main.py`).
2. Verify **Server IP Address** (`127.0.0.1`) and **Server Port** (`9443`).
3. Optional: Click **Test Connection** (`PING`) to confirm the TLS handshake and server reachability.
4. To create a new user account, click **Register New User**, enter a unique username (3–32 alphanumeric/underscore/hyphen characters) and password (min 4 characters), and confirm.
5. Enter your **Username** and **Password**, then click **Connect & Login**.

## 2. Browsing and Creating Files & Folders

- **Navigate Folders**: Double-click any `[DIR]` folder row in **Files & Folders**, or use **Up**, **Home (/)**, and **Refresh**.
- **Create Folder (`MKDIR`)**: Click **Create Folder**, enter the folder name, and optionally supply a protection password.
- **Create Nested Folders (`MKDIR_RECURSIVE`)**: Click **Create Nested Folders** and enter a path such as `/Documents/University/Networking` (or a relative path from the current folder).
- **Create File (`CREATE_FILE`)**: Click **Create File**, enter a filename, optional initial text (leave blank for a 0-byte empty file), and optional password.

## 3. Uploading and Downloading Files

- **Upload File (`UPLOAD`)**:
  1. Navigate to the destination folder.
  2. Click **Upload File** and select a local file.
  3. Choose whether to protect the uploaded file with a password.
  4. Observe live progress (bytes transferred, percentage, speed, status) in **Transfer Progress**.
  5. Note on creation timestamps: On Windows and macOS (Python 3.12+), SecureShare records `st_birthtime` as `source_created_at`; on Linux filesystems lacking `st_birthtime`, it falls back to `st_mtime` because POSIX `st_ctime` tracks inode metadata changes rather than creation time. The server separately records `uploaded_at`.
- **Download File (`DOWNLOAD`)**:
  1. Select a file (in **Files & Folders** or **Search**) and click **Download File**.
  2. Choose the local save location. If a file already exists at that path, SecureShare prompts explicitly before overwriting.
  3. If the file or any ancestor folder is password-protected, enter the password when prompted.
  4. SecureShare verifies the downloaded file's SHA-256 checksum against the server-provided checksum before finalizing the file.

## 4. Searching Files and Viewing Metadata

1. Open the **Search** tab.
2. Fill any combination of filters: **Filename** (partial, case-insensitive), **File Type/Ext**, **Uploader**, **Folder Scope**, **Min Size (B)**, **Max Size (B)**, **Date From**, and **Date To** (`YYYY-MM-DD`).
3. Click **Search**. Files stored inside locked password-protected folders are omitted until you unlock those folders.
4. Select a file and click **View Metadata** (`GET_METADATA`) to inspect File ID, Filename, File Type, File Size, Source Creation Time, Server Upload Time, Modified Time, Uploader/Owner, Virtual Path, Storage Path, Protection Status, and SHA-256 checksum.

## 5. Password Protection and Deletion

- **Set Password (`SET_PASSWORD`)**: Select a file or folder you own and click **Set Password**. Folder protection inherits recursively to all subfolders and files inside it.
- **Change Password (`SET_PASSWORD`)**: Select a protected resource you own, click **Change Password**, and enter current and new passwords. Changing a password invalidates all other users' unlocked session caches for that resource.
- **Remove Password (`REMOVE_PASSWORD`)**: Select a protected resource you own, click **Remove Password**, and verify the current password.
- **Delete File (`DELETE_FILE`) / Delete Folder (`DELETE_FOLDER`)**: Only the resource owner may delete files or folders. Deleting a non-empty folder requires explicit confirmation for recursive deletion (`recursive=True`), and fails if any descendant is owned by another user or locked.
- **Security Scope Note**: Resource passwords enforce server-mediated access control over protocol commands; files stored in `storage/` on the server host are not encrypted at rest.

## 6. Real-Time Notifications and Disconnecting

- The **Real-Time Notifications** panel displays timestamped server-pushed events (`FILE_UPLOADED`, `FILE_CREATED`, `FILE_DELETED`, `FOLDER_CREATED`, `FOLDER_DELETED`, `UPLOAD_COMPLETED`, `DOWNLOAD_COMPLETED`, `PASSWORD_UPDATED`) and automatically refreshes the current folder view when relevant changes occur.
- Click **Logout** to end your authenticated session while returning to the login screen, or **Disconnect** to close the TLS connection.
