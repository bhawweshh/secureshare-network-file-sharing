"""Thread-safe SQLite database layer for users, folders, files, passwords, and activity."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from common.utilities import ancestor_folder_paths, normalize_virtual_path, utc_now_iso
from server.security import PasswordHashRecord


class DatabaseError(Exception):
    """Base exception for SQLite persistence errors."""


class DuplicateResourceError(DatabaseError):
    """Raised when creating a user, file, or folder that already exists."""


class ResourceNotFoundError(DatabaseError):
    """Raised when a referenced user, file, or folder does not exist."""


class FolderNotEmptyError(DatabaseError):
    """Raised when attempting non-recursive deletion of a non-empty folder."""


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    iterations INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS folders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    parent_id INTEGER REFERENCES folders(id) ON DELETE CASCADE,
    virtual_path TEXT NOT NULL UNIQUE,
    owner_id INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL,
    UNIQUE(parent_id, name)
);

CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    folder_id INTEGER NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
    virtual_path TEXT NOT NULL UNIQUE,
    relative_storage_path TEXT NOT NULL UNIQUE,
    file_size INTEGER NOT NULL CHECK(file_size >= 0),
    file_type TEXT NOT NULL,
    source_created_at TEXT NOT NULL,
    uploaded_at TEXT NOT NULL,
    modified_at TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    uploader_id INTEGER NOT NULL REFERENCES users(id),
    uploader_username TEXT NOT NULL,
    UNIQUE(folder_id, filename)
);

CREATE TABLE IF NOT EXISTS resource_passwords (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    resource_type TEXT NOT NULL CHECK(resource_type IN ('file', 'folder')),
    resource_id TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    iterations INTEGER NOT NULL,
    set_by_user_id INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(resource_type, resource_id)
);

CREATE TABLE IF NOT EXISTS activity_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    user_id INTEGER REFERENCES users(id),
    username TEXT,
    action TEXT NOT NULL,
    resource_path TEXT,
    status TEXT NOT NULL,
    details TEXT
);

CREATE INDEX IF NOT EXISTS idx_folders_parent ON folders(parent_id);
CREATE INDEX IF NOT EXISTS idx_folders_vpath ON folders(virtual_path);
CREATE INDEX IF NOT EXISTS idx_files_folder ON files(folder_id);
CREATE INDEX IF NOT EXISTS idx_files_filename ON files(filename);
CREATE INDEX IF NOT EXISTS idx_files_type ON files(file_type);
CREATE INDEX IF NOT EXISTS idx_files_uploader ON files(uploader_username);
CREATE INDEX IF NOT EXISTS idx_files_size ON files(file_size);
CREATE INDEX IF NOT EXISTS idx_files_source_created ON files(source_created_at);
CREATE INDEX IF NOT EXISTS idx_rpass_lookup ON resource_passwords(resource_type, resource_id);
"""


class DatabaseManager:
    """Manages SQLite connections, schema initialization, and atomic queries."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            timeout=30.0,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._initialize_database()

    def _initialize_database(self) -> None:
        with self._lock:
            try:
                self._conn.execute("PRAGMA foreign_keys = ON;")
                self._conn.execute("PRAGMA journal_mode = WAL;")
                self._conn.execute("PRAGMA synchronous = NORMAL;")
                self._conn.executescript(SCHEMA_SQL)
                with self.write_transaction() as cur:
                    row = cur.execute(
                        "SELECT id FROM folders WHERE virtual_path = '/'",
                    ).fetchone()
                    if row is None:
                        cur.execute(
                            """
                            INSERT INTO folders (name, parent_id, virtual_path, owner_id, created_at)
                            VALUES ('/', NULL, '/', NULL, ?)
                            """,
                            (utc_now_iso(),),
                        )
            except sqlite3.Error as exc:
                raise DatabaseError(f"Failed to initialize SQLite database: {exc}") from exc

    @contextmanager
    def write_transaction(self) -> Iterator[sqlite3.Cursor]:
        """Acquire exclusive lock and run an immediate atomic transaction."""
        with self._lock:
            cur = self._conn.cursor()
            try:
                cur.execute("BEGIN IMMEDIATE")
                yield cur
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
            finally:
                cur.close()

    def close(self) -> None:
        """Close the underlying SQLite connection safely."""
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # User management
    # ------------------------------------------------------------------

    def create_user(self, username: str, password_rec: PasswordHashRecord) -> dict[str, Any]:
        """Insert a new unique user record."""
        now = utc_now_iso()
        try:
            with self.write_transaction() as cur:
                cur.execute(
                    """
                    INSERT INTO users (username, password_hash, salt, iterations, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        username,
                        password_rec.password_hash,
                        password_rec.salt,
                        password_rec.iterations,
                        now,
                    ),
                )
                user_id = cur.lastrowid
                row = cur.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                return dict(row)
        except sqlite3.IntegrityError as exc:
            raise DuplicateResourceError(f"Username {username!r} already exists") from exc
        except sqlite3.Error as exc:
            raise DatabaseError(f"Database error creating user: {exc}") from exc

    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            return dict(row) if row else None

    def update_user_last_login(self, user_id: int) -> None:
        with self.write_transaction() as cur:
            cur.execute(
                "UPDATE users SET last_login_at = ? WHERE id = ?",
                (utc_now_iso(), user_id),
            )

    # ------------------------------------------------------------------
    # Folder operations
    # ------------------------------------------------------------------

    def get_folder_by_path(self, virtual_path: str) -> dict[str, Any] | None:
        norm = normalize_virtual_path(virtual_path, allow_root=True)
        with self._lock:
            row = self._conn.execute(
                """
                SELECT f.*, u.username AS owner_username,
                       CASE WHEN rp.id IS NOT NULL THEN 1 ELSE 0 END AS is_protected
                FROM folders f
                LEFT JOIN users u ON u.id = f.owner_id
                LEFT JOIN resource_passwords rp
                       ON rp.resource_type = 'folder' AND rp.resource_id = CAST(f.id AS TEXT)
                WHERE f.virtual_path = ?
                """,
                (norm,),
            ).fetchone()
            return dict(row) if row else None

    def get_folder_by_id(self, folder_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT f.*, u.username AS owner_username,
                       CASE WHEN rp.id IS NOT NULL THEN 1 ELSE 0 END AS is_protected
                FROM folders f
                LEFT JOIN users u ON u.id = f.owner_id
                LEFT JOIN resource_passwords rp
                       ON rp.resource_type = 'folder' AND rp.resource_id = CAST(f.id AS TEXT)
                WHERE f.id = ?
                """,
                (folder_id,),
            ).fetchone()
            return dict(row) if row else None

    def _check_name_conflict(self, cur: sqlite3.Cursor, folder_id: int, name: str) -> None:
        """Ensure neither a folder nor a file already uses ``name`` inside ``folder_id``."""
        existing_folder = cur.execute(
            "SELECT id FROM folders WHERE parent_id = ? AND name = ?",
            (folder_id, name),
        ).fetchone()
        if existing_folder is not None:
            raise DuplicateResourceError(f"A folder named {name!r} already exists in this folder")

        existing_file = cur.execute(
            "SELECT id FROM files WHERE folder_id = ? AND filename = ?",
            (folder_id, name),
        ).fetchone()
        if existing_file is not None:
            raise DuplicateResourceError(f"A file named {name!r} already exists in this folder")

    def create_folder(
        self,
        parent_path: str,
        name: str,
        owner_id: int,
        password_rec: PasswordHashRecord | None = None,
    ) -> dict[str, Any]:
        """Create a single folder under ``parent_path`` atomically."""
        norm_parent = normalize_virtual_path(parent_path, allow_root=True)
        child_vpath = f"/{name}" if norm_parent == "/" else f"{norm_parent}/{name}"
        now = utc_now_iso()

        with self.write_transaction() as cur:
            parent_row = cur.execute(
                "SELECT id FROM folders WHERE virtual_path = ?",
                (norm_parent,),
            ).fetchone()
            if parent_row is None:
                raise ResourceNotFoundError(f"Parent folder not found: {norm_parent}")
            parent_id = int(parent_row["id"])
            self._check_name_conflict(cur, parent_id, name)

            cur.execute(
                """
                INSERT INTO folders (name, parent_id, virtual_path, owner_id, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (name, parent_id, child_vpath, owner_id, now),
            )
            folder_id = int(cur.lastrowid)

            if password_rec is not None:
                cur.execute(
                    """
                    INSERT INTO resource_passwords
                        (resource_type, resource_id, password_hash, salt, iterations, set_by_user_id, created_at, updated_at)
                    VALUES ('folder', ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(folder_id),
                        password_rec.password_hash,
                        password_rec.salt,
                        password_rec.iterations,
                        owner_id,
                        now,
                        now,
                    ),
                )

        folder = self.get_folder_by_id(folder_id)
        assert folder is not None
        return folder

    def create_folders_recursive(
        self,
        target_path: str,
        owner_id: int,
        leaf_password_rec: PasswordHashRecord | None = None,
    ) -> list[dict[str, Any]]:
        """Create nested folders from root down to ``target_path`` atomically.

        Returns the list of newly created folder records. Raises
        ``DuplicateResourceError`` if the target leaf folder already exists or
        if any segment conflicts with an existing file.
        """
        norm_target = normalize_virtual_path(target_path, allow_root=False)
        segments = norm_target.strip("/").split("/")
        now = utc_now_iso()
        created_ids: list[int] = []

        with self.write_transaction() as cur:
            root_row = cur.execute(
                "SELECT id FROM folders WHERE virtual_path = '/'",
            ).fetchone()
            assert root_row is not None
            current_parent_id = int(root_row["id"])
            current_vpath = ""

            for idx, segment in enumerate(segments):
                is_leaf = idx == len(segments) - 1
                current_vpath = f"{current_vpath}/{segment}"

                existing_file = cur.execute(
                    "SELECT id FROM files WHERE folder_id = ? AND filename = ?",
                    (current_parent_id, segment),
                ).fetchone()
                if existing_file is not None:
                    raise DuplicateResourceError(
                        f"Cannot create folder {current_vpath!r}: a file with that name exists"
                    )

                existing_folder = cur.execute(
                    "SELECT id FROM folders WHERE parent_id = ? AND name = ?",
                    (current_parent_id, segment),
                ).fetchone()
                if existing_folder is not None:
                    if is_leaf:
                        raise DuplicateResourceError(f"Folder {norm_target!r} already exists")
                    current_parent_id = int(existing_folder["id"])
                    continue

                cur.execute(
                    """
                    INSERT INTO folders (name, parent_id, virtual_path, owner_id, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (segment, current_parent_id, current_vpath, owner_id, now),
                )
                new_id = int(cur.lastrowid)
                created_ids.append(new_id)
                current_parent_id = new_id

                if is_leaf and leaf_password_rec is not None:
                    cur.execute(
                        """
                        INSERT INTO resource_passwords
                            (resource_type, resource_id, password_hash, salt, iterations, set_by_user_id, created_at, updated_at)
                        VALUES ('folder', ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            str(new_id),
                            leaf_password_rec.password_hash,
                            leaf_password_rec.salt,
                            leaf_password_rec.iterations,
                            owner_id,
                            now,
                            now,
                        ),
                    )

        return [f for fid in created_ids if (f := self.get_folder_by_id(fid)) is not None]

    def list_folder_contents(self, folder_id: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Return ``(subfolders, files)`` directly inside ``folder_id``."""
        with self._lock:
            folders = self._conn.execute(
                """
                SELECT f.*, u.username AS owner_username,
                       CASE WHEN rp.id IS NOT NULL THEN 1 ELSE 0 END AS is_protected
                FROM folders f
                LEFT JOIN users u ON u.id = f.owner_id
                LEFT JOIN resource_passwords rp
                       ON rp.resource_type = 'folder' AND rp.resource_id = CAST(f.id AS TEXT)
                WHERE f.parent_id = ?
                ORDER BY f.name COLLATE NOCASE ASC
                """,
                (folder_id,),
            ).fetchall()

            files = self._conn.execute(
                """
                SELECT fl.*,
                       CASE WHEN rp.id IS NOT NULL THEN 1 ELSE 0 END AS is_protected
                FROM files fl
                LEFT JOIN resource_passwords rp
                       ON rp.resource_type = 'file' AND rp.resource_id = fl.id
                WHERE fl.folder_id = ?
                ORDER BY fl.filename COLLATE NOCASE ASC
                """,
                (folder_id,),
            ).fetchall()
            return [dict(r) for r in folders], [dict(r) for r in files]

    def get_folder_subtree(self, folder_id: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Return all folders (including root of subtree) and files beneath ``folder_id``."""
        with self._lock:
            folders = self._conn.execute(
                """
                WITH RECURSIVE subtree(id) AS (
                    SELECT id FROM folders WHERE id = ?
                    UNION ALL
                    SELECT f.id FROM folders f JOIN subtree s ON f.parent_id = s.id
                )
                SELECT f.*, u.username AS owner_username,
                       CASE WHEN rp.id IS NOT NULL THEN 1 ELSE 0 END AS is_protected
                FROM folders f
                JOIN subtree s ON f.id = s.id
                LEFT JOIN users u ON u.id = f.owner_id
                LEFT JOIN resource_passwords rp
                       ON rp.resource_type = 'folder' AND rp.resource_id = CAST(f.id AS TEXT)
                """,
                (folder_id,),
            ).fetchall()

            files = self._conn.execute(
                """
                WITH RECURSIVE subtree(id) AS (
                    SELECT id FROM folders WHERE id = ?
                    UNION ALL
                    SELECT f.id FROM folders f JOIN subtree s ON f.parent_id = s.id
                )
                SELECT fl.*,
                       CASE WHEN rp.id IS NOT NULL THEN 1 ELSE 0 END AS is_protected
                FROM files fl
                JOIN subtree s ON fl.folder_id = s.id
                LEFT JOIN resource_passwords rp
                       ON rp.resource_type = 'file' AND rp.resource_id = fl.id
                """,
                (folder_id,),
            ).fetchall()
            return [dict(r) for r in folders], [dict(r) for r in files]

    def delete_folder(self, folder_id: int, recursive: bool = False) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Delete a folder (and optionally its subtree) and return deleted folders and files."""
        with self.write_transaction() as cur:
            target = cur.execute("SELECT * FROM folders WHERE id = ?", (folder_id,)).fetchone()
            if target is None:
                raise ResourceNotFoundError("Folder not found")
            if target["virtual_path"] == "/":
                raise DatabaseError("Root folder '/' cannot be deleted")

            subfolders, files = self.get_folder_subtree(folder_id)
            if not recursive and (len(subfolders) > 1 or len(files) > 0):
                raise FolderNotEmptyError("Folder is not empty; recursive deletion is required")

            for f in files:
                cur.execute(
                    "DELETE FROM resource_passwords WHERE resource_type = 'file' AND resource_id = ?",
                    (f["id"],),
                )
            for d in subfolders:
                cur.execute(
                    "DELETE FROM resource_passwords WHERE resource_type = 'folder' AND resource_id = ?",
                    (str(d["id"]),),
                )

            cur.execute("DELETE FROM folders WHERE id = ?", (folder_id,))
            return subfolders, files

    # ------------------------------------------------------------------
    # File operations
    # ------------------------------------------------------------------

    def check_file_creatable(self, folder_id: int, filename: str) -> None:
        """Check before upload whether ``filename`` can be created inside ``folder_id``."""
        with self._lock:
            folder = self._conn.execute("SELECT id FROM folders WHERE id = ?", (folder_id,)).fetchone()
            if folder is None:
                raise ResourceNotFoundError("Destination folder not found")
            existing_file = self._conn.execute(
                "SELECT id FROM files WHERE folder_id = ? AND filename = ?",
                (folder_id, filename),
            ).fetchone()
            if existing_file is not None:
                raise DuplicateResourceError(f"A file named {filename!r} already exists in this folder")
            existing_folder = self._conn.execute(
                "SELECT id FROM folders WHERE parent_id = ? AND name = ?",
                (folder_id, filename),
            ).fetchone()
            if existing_folder is not None:
                raise DuplicateResourceError(f"A folder named {filename!r} already exists in this folder")

    def create_file_record(
        self,
        file_id: str,
        filename: str,
        folder_id: int,
        virtual_path: str,
        relative_storage_path: str,
        file_size: int,
        file_type: str,
        source_created_at: str,
        sha256: str,
        uploader_id: int,
        uploader_username: str,
        password_rec: PasswordHashRecord | None = None,
    ) -> dict[str, Any]:
        """Atomically insert a file metadata record (and optional password)."""
        now = utc_now_iso()
        with self.write_transaction() as cur:
            folder_row = cur.execute("SELECT id FROM folders WHERE id = ?", (folder_id,)).fetchone()
            if folder_row is None:
                raise ResourceNotFoundError("Destination folder not found")
            self._check_name_conflict(cur, folder_id, filename)

            cur.execute(
                """
                INSERT INTO files (
                    id, filename, folder_id, virtual_path, relative_storage_path,
                    file_size, file_type, source_created_at, uploaded_at, modified_at,
                    sha256, uploader_id, uploader_username
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    file_id,
                    filename,
                    folder_id,
                    virtual_path,
                    relative_storage_path,
                    file_size,
                    file_type,
                    source_created_at,
                    now,
                    now,
                    sha256,
                    uploader_id,
                    uploader_username,
                ),
            )

            if password_rec is not None:
                cur.execute(
                    """
                    INSERT INTO resource_passwords
                        (resource_type, resource_id, password_hash, salt, iterations, set_by_user_id, created_at, updated_at)
                    VALUES ('file', ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        file_id,
                        password_rec.password_hash,
                        password_rec.salt,
                        password_rec.iterations,
                        uploader_id,
                        now,
                        now,
                    ),
                )

        record = self.get_file_by_path(virtual_path)
        assert record is not None
        return record

    def get_file_by_path(self, virtual_path: str) -> dict[str, Any] | None:
        norm = normalize_virtual_path(virtual_path, allow_root=False)
        with self._lock:
            row = self._conn.execute(
                """
                SELECT fl.*, d.virtual_path AS folder_path,
                       CASE WHEN rp.id IS NOT NULL THEN 1 ELSE 0 END AS is_protected
                FROM files fl
                JOIN folders d ON d.id = fl.folder_id
                LEFT JOIN resource_passwords rp
                       ON rp.resource_type = 'file' AND rp.resource_id = fl.id
                WHERE fl.virtual_path = ?
                """,
                (norm,),
            ).fetchone()
            return dict(row) if row else None

    def delete_file(self, file_id: str) -> dict[str, Any]:
        with self.write_transaction() as cur:
            row = cur.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
            if row is None:
                raise ResourceNotFoundError("File not found")
            cur.execute(
                "DELETE FROM resource_passwords WHERE resource_type = 'file' AND resource_id = ?",
                (file_id,),
            )
            cur.execute("DELETE FROM files WHERE id = ?", (file_id,))
            return dict(row)

    # ------------------------------------------------------------------
    # Search
    # ------------------------------------------------------------------

    def search_files(
        self,
        filename: str | None = None,
        file_type: str | None = None,
        uploader: str | None = None,
        min_size: int | None = None,
        max_size: int | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        folder_path: str | None = None,
    ) -> list[dict[str, Any]]:
        """Query file metadata using parameterized filters."""
        clauses: list[str] = []
        params: list[Any] = []

        if filename:
            clauses.append("LOWER(fl.filename) LIKE ?")
            params.append(f"%{filename.strip().lower()}%")
        if file_type:
            cleaned_type = file_type.strip().lower().lstrip(".")
            clauses.append("LOWER(fl.file_type) = ?")
            params.append(cleaned_type)
        if uploader:
            clauses.append("LOWER(fl.uploader_username) LIKE ?")
            params.append(f"%{uploader.strip().lower()}%")
        if min_size is not None:
            clauses.append("fl.file_size >= ?")
            params.append(int(min_size))
        if max_size is not None:
            clauses.append("fl.file_size <= ?")
            params.append(int(max_size))
        if date_from:
            clauses.append("fl.source_created_at >= ?")
            params.append(date_from.strip())
        if date_to:
            bound = date_to.strip()
            if len(bound) == 10:  # YYYY-MM-DD -> include entire end day
                bound = f"{bound}T23:59:59Z"
            clauses.append("fl.source_created_at <= ?")
            params.append(bound)
        if folder_path:
            norm_folder = normalize_virtual_path(folder_path, allow_root=True)
            if norm_folder != "/":
                clauses.append("(d.virtual_path = ? OR d.virtual_path LIKE ?)")
                params.extend([norm_folder, f"{norm_folder}/%"])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT fl.*, d.virtual_path AS folder_path,
                   CASE WHEN rp.id IS NOT NULL THEN 1 ELSE 0 END AS is_protected
            FROM files fl
            JOIN folders d ON d.id = fl.folder_id
            LEFT JOIN resource_passwords rp
                   ON rp.resource_type = 'file' AND rp.resource_id = fl.id
            {where_sql}
            ORDER BY fl.uploaded_at DESC, fl.filename COLLATE NOCASE ASC
        """
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Resource password protection
    # ------------------------------------------------------------------

    def get_resource_password(self, resource_type: str, resource_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM resource_passwords
                WHERE resource_type = ? AND resource_id = ?
                """,
                (resource_type, str(resource_id)),
            ).fetchone()
            return dict(row) if row else None

    def set_resource_password(
        self,
        resource_type: str,
        resource_id: str,
        password_rec: PasswordHashRecord,
        set_by_user_id: int,
    ) -> None:
        now = utc_now_iso()
        with self.write_transaction() as cur:
            existing = cur.execute(
                "SELECT id FROM resource_passwords WHERE resource_type = ? AND resource_id = ?",
                (resource_type, str(resource_id)),
            ).fetchone()
            if existing is not None:
                cur.execute(
                    """
                    UPDATE resource_passwords
                    SET password_hash = ?, salt = ?, iterations = ?, set_by_user_id = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        password_rec.password_hash,
                        password_rec.salt,
                        password_rec.iterations,
                        set_by_user_id,
                        now,
                        existing["id"],
                    ),
                )
            else:
                cur.execute(
                    """
                    INSERT INTO resource_passwords
                        (resource_type, resource_id, password_hash, salt, iterations, set_by_user_id, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        resource_type,
                        str(resource_id),
                        password_rec.password_hash,
                        password_rec.salt,
                        password_rec.iterations,
                        set_by_user_id,
                        now,
                        now,
                    ),
                )

    def remove_resource_password(self, resource_type: str, resource_id: str) -> bool:
        with self.write_transaction() as cur:
            cur.execute(
                "DELETE FROM resource_passwords WHERE resource_type = ? AND resource_id = ?",
                (resource_type, str(resource_id)),
            )
            return cur.rowcount > 0

    def get_protected_ancestors(self, folder_virtual_path: str) -> list[dict[str, Any]]:
        """Return ordered protected ancestor folders (from '/' down to ``folder_virtual_path``)."""
        paths = ancestor_folder_paths(folder_virtual_path)
        placeholders = ",".join("?" for _ in paths)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT f.id, f.name, f.virtual_path, f.owner_id,
                       rp.password_hash, rp.salt, rp.iterations
                FROM folders f
                JOIN resource_passwords rp
                  ON rp.resource_type = 'folder' AND rp.resource_id = CAST(f.id AS TEXT)
                WHERE f.virtual_path IN ({placeholders})
                ORDER BY LENGTH(f.virtual_path) ASC
                """,
                paths,
            ).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Activity logging
    # ------------------------------------------------------------------

    def log_activity(
        self,
        action: str,
        status: str,
        user_id: int | None = None,
        username: str | None = None,
        resource_path: str | None = None,
        details: str | None = None,
    ) -> None:
        try:
            with self.write_transaction() as cur:
                cur.execute(
                    """
                    INSERT INTO activity_logs (timestamp, user_id, username, action, resource_path, status, details)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (utc_now_iso(), user_id, username, action, resource_path, status, details),
                )
        except sqlite3.Error:
            # Activity logging must not crash core operations
            pass
