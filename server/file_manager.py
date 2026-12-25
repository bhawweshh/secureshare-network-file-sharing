"""Server-side file, folder, metadata, search, transfer, and access-control manager."""

from __future__ import annotations

import hashlib
import logging
import os
import shutil
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, IO

from common.constants import ErrorCode
from common.protocol import generate_id
from common.utilities import (
    PathValidationError,
    extract_file_type,
    normalize_virtual_path,
    safe_resolve_storage_path,
    split_virtual_path,
    utc_now_iso,
    validate_resource_name,
)
from server.database import (
    DatabaseManager,
    DuplicateResourceError,
    FolderNotEmptyError,
    ResourceNotFoundError,
)
from server.security import hash_password, validate_password_policy, verify_password
from server.user_manager import UserManager, UserSession


class FileOperationError(Exception):
    """Domain error with an explicit protocol ErrorCode."""

    def __init__(self, message: str, error_code: ErrorCode) -> None:
        super().__init__(message)
        self.error_code = error_code


class ResourcePasswordRequiredError(FileOperationError):
    """Raised when accessing a password-protected file or folder without authorization."""

    def __init__(
        self,
        resource_type: str,
        resource_path: str,
        wrong_password: bool = False,
        locked_seconds: int = 0,
    ) -> None:
        if locked_seconds > 0:
            code = ErrorCode.AUTH_LOCKED
            msg = f"Too many incorrect password attempts for {resource_path}. Retry in {locked_seconds}s."
        elif wrong_password:
            code = ErrorCode.WRONG_RESOURCE_PASSWORD
            msg = f"Incorrect password for protected {resource_type}: {resource_path}"
        else:
            code = ErrorCode.PASSWORD_REQUIRED
            msg = f"Password required to access protected {resource_type}: {resource_path}"
        super().__init__(msg, code)
        self.resource_type = resource_type
        self.resource_path = resource_path


@dataclass
class UploadTransfer:
    """Tracks an active chunked upload to a temporary server file."""

    transfer_id: str
    session_id: str
    user_id: int
    username: str
    folder_id: int
    folder_path: str
    filename: str
    virtual_path: str
    expected_size: int
    expected_sha256: str
    source_created_at: str
    temp_path: Path
    file_handle: IO[bytes]
    password_hash_record: Any = None
    bytes_received: int = 0
    expected_chunk_index: int = 0
    hasher: Any = field(default_factory=hashlib.sha256)
    lock: threading.Lock = field(default_factory=threading.Lock)


class FileManager:
    """Coordinates storage I/O, metadata persistence, search, and access enforcement."""

    def __init__(
        self,
        db: DatabaseManager,
        user_manager: UserManager,
        storage_dir: str | Path,
        max_file_size: int = 104857600,
        chunk_size: int = 65536,
        hash_iterations: int = 200000,
        logger: logging.Logger | None = None,
    ) -> None:
        self.db = db
        self.user_manager = user_manager
        self.storage_root = Path(storage_dir).resolve()
        self.temp_upload_dir = self.storage_root / ".tmp_uploads"
        self.storage_root.mkdir(parents=True, exist_ok=True)
        self.temp_upload_dir.mkdir(parents=True, exist_ok=True)
        self.max_file_size = max_file_size
        self.chunk_size = chunk_size
        self.hash_iterations = hash_iterations
        self.logger = logger or logging.getLogger("secureshare.server")
        self._uploads_lock = threading.Lock()
        self._active_uploads: dict[str, UploadTransfer] = {}

    # ------------------------------------------------------------------
    # Access & password validation helpers
    # ------------------------------------------------------------------

    def _verify_rate_limited_resource_pw(
        self,
        session: UserSession,
        resource_key: str,
        candidate_password: str | None,
        stored_hash: str,
        salt: str,
        iterations: int,
        resource_type: str,
        resource_path: str,
    ) -> None:
        rate_key = f"res:{session.session_id}:{resource_key}"
        allowed, retry_after = self.user_manager.rate_limiter.check_allowed(rate_key)
        if not allowed:
            raise ResourcePasswordRequiredError(
                resource_type, resource_path, wrong_password=True, locked_seconds=retry_after
            )
        if not candidate_password:
            raise ResourcePasswordRequiredError(resource_type, resource_path, wrong_password=False)
        if not verify_password(candidate_password, stored_hash, salt, int(iterations)):
            locked, retry = self.user_manager.rate_limiter.record_failure(rate_key)
            raise ResourcePasswordRequiredError(
                resource_type,
                resource_path,
                wrong_password=True,
                locked_seconds=retry if locked else 0,
            )
        self.user_manager.rate_limiter.record_success(rate_key)

    def ensure_folder_access(
        self,
        session: UserSession,
        folder_virtual_path: str,
        provided_password: str | None = None,
    ) -> dict[str, Any]:
        """Ensure folder exists and session is authorized for all protected ancestors."""
        norm_path = self._safe_norm_path(folder_virtual_path, allow_root=True)
        folder = self.db.get_folder_by_path(norm_path)
        if folder is None:
            raise FileOperationError(f"Folder not found: {norm_path}", ErrorCode.NOT_FOUND)

        protected_ancestors = self.db.get_protected_ancestors(norm_path)
        for anc in protected_ancestors:
            anc_id = int(anc["id"])
            if self.user_manager.is_folder_unlocked(session.session_id, anc_id):
                continue
            self._verify_rate_limited_resource_pw(
                session=session,
                resource_key=f"folder:{anc_id}",
                candidate_password=provided_password,
                stored_hash=anc["password_hash"],
                salt=anc["salt"],
                iterations=int(anc["iterations"]),
                resource_type="folder",
                resource_path=anc["virtual_path"],
            )
            self.user_manager.unlock_folder(session.session_id, anc_id)
            # Do not reuse the same plaintext password across nested protected folders
            provided_password = None
        return folder

    def ensure_file_access(
        self,
        session: UserSession,
        file_virtual_path: str,
        provided_password: str | None = None,
    ) -> dict[str, Any]:
        """Ensure file exists and session is authorized for ancestor folders and the file itself."""
        norm_path = self._safe_norm_path(file_virtual_path, allow_root=False)
        file_rec = self.db.get_file_by_path(norm_path)
        if file_rec is None:
            raise FileOperationError(f"File not found: {norm_path}", ErrorCode.NOT_FOUND)

        # If the file itself has no separate password, allow provided_password to unlock a single locked ancestor
        anc_pw = provided_password if not file_rec["is_protected"] else None
        self.ensure_folder_access(session, file_rec["folder_path"], provided_password=anc_pw)

        if file_rec["is_protected"] and not self.user_manager.is_file_unlocked(session.session_id, file_rec["id"]):
            rp = self.db.get_resource_password("file", file_rec["id"])
            if rp is not None:
                self._verify_rate_limited_resource_pw(
                    session=session,
                    resource_key=f"file:{file_rec['id']}",
                    candidate_password=provided_password,
                    stored_hash=rp["password_hash"],
                    salt=rp["salt"],
                    iterations=int(rp["iterations"]),
                    resource_type="file",
                    resource_path=file_rec["virtual_path"],
                )
                self.user_manager.unlock_file(session.session_id, file_rec["id"])
        return file_rec

    def is_path_accessible_without_prompt(self, session: UserSession, folder_path: str) -> bool:
        """Return True iff every protected ancestor of ``folder_path`` is already unlocked in ``session``."""
        protected = self.db.get_protected_ancestors(folder_path)
        return all(
            self.user_manager.is_folder_unlocked(session.session_id, int(anc["id"]))
            for anc in protected
        )

    def _safe_norm_path(self, raw_path: str | None, allow_root: bool = True) -> str:
        try:
            return normalize_virtual_path(raw_path, allow_root=allow_root)
        except PathValidationError as exc:
            msg = str(exc)
            code = ErrorCode.PATH_TRAVERSAL if ".." in str(raw_path or "") else ErrorCode.INVALID_PATH
            raise FileOperationError(msg, code) from exc

    def _safe_name(self, raw_name: str) -> str:
        try:
            return validate_resource_name(raw_name)
        except PathValidationError as exc:
            code = ErrorCode.PATH_TRAVERSAL if ".." in str(raw_name or "") else ErrorCode.INVALID_PATH
            raise FileOperationError(str(exc), code) from exc

    # ------------------------------------------------------------------
    # Directory listing and folder operations
    # ------------------------------------------------------------------

    def list_directory(
        self,
        session: UserSession,
        folder_path: str = "/",
        password: str | None = None,
    ) -> dict[str, Any]:
        folder = self.ensure_folder_access(session, folder_path, provided_password=password)
        subfolders, files = self.db.list_folder_contents(int(folder["id"]))
        return {
            "folder_path": folder["virtual_path"],
            "folders": [
                {
                    "name": d["name"],
                    "virtual_path": d["virtual_path"],
                    "owner": d["owner_username"] or "system",
                    "created_at": d["created_at"],
                    "is_protected": bool(d["is_protected"]),
                }
                for d in subfolders
            ],
            "files": [self._format_file_listing_item(f) for f in files],
        }

    def create_folder(
        self,
        session: UserSession,
        parent_path: str,
        name: str,
        password: str | None = None,
    ) -> dict[str, Any]:
        clean_name = self._safe_name(name)
        parent = self.ensure_folder_access(session, parent_path)
        pw_rec = None
        if password:
            validate_password_policy(password, min_length=4)
            pw_rec = hash_password(password, iterations=self.hash_iterations)

        target_vpath = f"/{clean_name}" if parent["virtual_path"] == "/" else f"{parent['virtual_path']}/{clean_name}"
        disk_path = safe_resolve_storage_path(self.storage_root, target_vpath)

        try:
            folder = self.db.create_folder(parent["virtual_path"], clean_name, session.user_id, password_rec=pw_rec)
        except DuplicateResourceError as exc:
            raise FileOperationError(str(exc), ErrorCode.ALREADY_EXISTS) from exc
        except ResourceNotFoundError as exc:
            raise FileOperationError(str(exc), ErrorCode.NOT_FOUND) from exc

        disk_path.mkdir(parents=True, exist_ok=True)
        if pw_rec is not None:
            self.user_manager.unlock_folder(session.session_id, int(folder["id"]))

        self.db.log_activity("MKDIR", "SUCCESS", session.user_id, session.username, folder["virtual_path"])
        self.logger.info("Folder created '%s' by '%s'", folder["virtual_path"], session.username)
        return {
            "name": folder["name"],
            "virtual_path": folder["virtual_path"],
            "owner": session.username,
            "created_at": folder["created_at"],
            "is_protected": bool(folder["is_protected"]),
        }

    def create_folders_recursive(
        self,
        session: UserSession,
        target_path: str,
        password: str | None = None,
    ) -> list[dict[str, Any]]:
        norm_target = self._safe_norm_path(target_path, allow_root=False)
        # Ensure any existing ancestor along the path is accessible to this session
        parts = norm_target.strip("/").split("/")
        walk = ""
        for part in parts:
            walk = f"{walk}/{part}"
            existing = self.db.get_folder_by_path(walk)
            if existing is not None:
                self.ensure_folder_access(session, walk)

        pw_rec = None
        if password:
            validate_password_policy(password, min_length=4)
            pw_rec = hash_password(password, iterations=self.hash_iterations)

        try:
            created = self.db.create_folders_recursive(norm_target, session.user_id, leaf_password_rec=pw_rec)
        except DuplicateResourceError as exc:
            raise FileOperationError(str(exc), ErrorCode.ALREADY_EXISTS) from exc

        disk_path = safe_resolve_storage_path(self.storage_root, norm_target)
        disk_path.mkdir(parents=True, exist_ok=True)

        if pw_rec is not None and created:
            self.user_manager.unlock_folder(session.session_id, int(created[-1]["id"]))

        self.db.log_activity("MKDIR_RECURSIVE", "SUCCESS", session.user_id, session.username, norm_target)
        self.logger.info("Recursive folders created '%s' by '%s'", norm_target, session.username)
        return [
            {
                "name": d["name"],
                "virtual_path": d["virtual_path"],
                "owner": session.username,
                "created_at": d["created_at"],
                "is_protected": bool(d["is_protected"]),
            }
            for d in created
        ]

    # ------------------------------------------------------------------
    # File creation, upload, download, and deletion
    # ------------------------------------------------------------------

    def create_file(
        self,
        session: UserSession,
        folder_path: str,
        filename: str,
        content_bytes: bytes = b"",
        password: str | None = None,
    ) -> dict[str, Any]:
        clean_name = self._safe_name(filename)
        folder = self.ensure_folder_access(session, folder_path)
        if len(content_bytes) > self.max_file_size:
            raise FileOperationError(
                f"File size {len(content_bytes)} exceeds limit {self.max_file_size}",
                ErrorCode.FILE_TOO_LARGE,
            )

        pw_rec = None
        if password:
            validate_password_policy(password, min_length=4)
            pw_rec = hash_password(password, iterations=self.hash_iterations)

        try:
            self.db.check_file_creatable(int(folder["id"]), clean_name)
        except DuplicateResourceError as exc:
            raise FileOperationError(str(exc), ErrorCode.ALREADY_EXISTS) from exc

        file_id = generate_id()
        vpath = f"/{clean_name}" if folder["virtual_path"] == "/" else f"{folder['virtual_path']}/{clean_name}"
        disk_path = safe_resolve_storage_path(self.storage_root, vpath)
        disk_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = self.temp_upload_dir / f"{file_id}.part"
        sha256_hex = hashlib.sha256(content_bytes).hexdigest()
        now = utc_now_iso()

        try:
            temp_path.write_bytes(content_bytes)
            os.replace(temp_path, disk_path)
            rel_path = str(disk_path.relative_to(self.storage_root)).replace("\\", "/")
            record = self.db.create_file_record(
                file_id=file_id,
                filename=clean_name,
                folder_id=int(folder["id"]),
                virtual_path=vpath,
                relative_storage_path=rel_path,
                file_size=len(content_bytes),
                file_type=extract_file_type(clean_name),
                source_created_at=now,
                sha256=sha256_hex,
                uploader_id=session.user_id,
                uploader_username=session.username,
                password_rec=pw_rec,
            )
        except DuplicateResourceError as exc:
            disk_path.unlink(missing_ok=True)
            temp_path.unlink(missing_ok=True)
            raise FileOperationError(str(exc), ErrorCode.ALREADY_EXISTS) from exc
        except OSError as exc:
            temp_path.unlink(missing_ok=True)
            raise FileOperationError(f"Storage write error: {exc}", ErrorCode.STORAGE_ERROR) from exc

        if pw_rec is not None:
            self.user_manager.unlock_file(session.session_id, file_id)

        self.db.log_activity("CREATE_FILE", "SUCCESS", session.user_id, session.username, vpath)
        self.logger.info("File created '%s' (%d bytes) by '%s'", vpath, len(content_bytes), session.username)
        return self._format_file_metadata(record)

    def init_upload(
        self,
        session: UserSession,
        folder_path: str,
        filename: str,
        file_size: int,
        sha256_hex: str,
        source_created_at: str | None = None,
        password: str | None = None,
        transfer_id: str | None = None,
    ) -> UploadTransfer:
        clean_name = self._safe_name(filename)
        if not isinstance(file_size, int) or isinstance(file_size, bool) or file_size < 0:
            raise FileOperationError("Invalid file_size", ErrorCode.INVALID_MESSAGE)
        if file_size > self.max_file_size:
            raise FileOperationError(
                f"File size {file_size} bytes exceeds maximum allowed {self.max_file_size} bytes",
                ErrorCode.FILE_TOO_LARGE,
            )
        if not isinstance(sha256_hex, str) or len(sha256_hex) != 64:
            raise FileOperationError("Invalid SHA-256 checksum format", ErrorCode.INVALID_MESSAGE)
        try:
            int(sha256_hex, 16)
        except ValueError as exc:
            raise FileOperationError("SHA-256 checksum must be hexadecimal", ErrorCode.INVALID_MESSAGE) from exc

        folder = self.ensure_folder_access(session, folder_path)
        pw_rec = None
        if password:
            validate_password_policy(password, min_length=4)
            pw_rec = hash_password(password, iterations=self.hash_iterations)

        try:
            self.db.check_file_creatable(int(folder["id"]), clean_name)
        except DuplicateResourceError as exc:
            raise FileOperationError(str(exc), ErrorCode.ALREADY_EXISTS) from exc

        tid = transfer_id or generate_id()
        vpath = f"/{clean_name}" if folder["virtual_path"] == "/" else f"{folder['virtual_path']}/{clean_name}"
        # Validate destination storage path before opening temp file
        safe_resolve_storage_path(self.storage_root, vpath)
        temp_path = self.temp_upload_dir / f"{tid}.part"

        try:
            handle = open(temp_path, "wb")
        except OSError as exc:
            raise FileOperationError(f"Unable to allocate temporary upload file: {exc}", ErrorCode.STORAGE_ERROR) from exc

        transfer = UploadTransfer(
            transfer_id=tid,
            session_id=session.session_id,
            user_id=session.user_id,
            username=session.username,
            folder_id=int(folder["id"]),
            folder_path=folder["virtual_path"],
            filename=clean_name,
            virtual_path=vpath,
            expected_size=file_size,
            expected_sha256=sha256_hex.lower(),
            source_created_at=source_created_at or utc_now_iso(),
            temp_path=temp_path,
            file_handle=handle,
            password_hash_record=pw_rec,
        )
        with self._uploads_lock:
            self._active_uploads[tid] = transfer
        return transfer

    def write_upload_chunk(self, session: UserSession, transfer_id: str, chunk_index: int, data: bytes) -> UploadTransfer:
        with self._uploads_lock:
            transfer = self._active_uploads.get(transfer_id)
        if transfer is None or transfer.session_id != session.session_id:
            raise FileOperationError(f"Unknown upload transfer_id: {transfer_id}", ErrorCode.NOT_FOUND)

        with transfer.lock:
            if chunk_index != transfer.expected_chunk_index:
                raise FileOperationError(
                    f"Out-of-order chunk {chunk_index}, expected {transfer.expected_chunk_index}",
                    ErrorCode.TRANSFER_INTERRUPTED,
                )
            if transfer.bytes_received + len(data) > transfer.expected_size:
                raise FileOperationError(
                    "Uploaded bytes exceed declared file_size",
                    ErrorCode.FILE_TOO_LARGE,
                )
            transfer.file_handle.write(data)
            transfer.hasher.update(data)
            transfer.bytes_received += len(data)
            transfer.expected_chunk_index += 1
        return transfer

    def complete_upload(self, session: UserSession, transfer_id: str) -> dict[str, Any]:
        with self._uploads_lock:
            transfer = self._active_uploads.pop(transfer_id, None)
        if transfer is None or transfer.session_id != session.session_id:
            raise FileOperationError(f"Unknown upload transfer_id: {transfer_id}", ErrorCode.NOT_FOUND)

        with transfer.lock:
            try:
                transfer.file_handle.flush()
                transfer.file_handle.close()
            except OSError:
                pass

            if transfer.bytes_received != transfer.expected_size:
                transfer.temp_path.unlink(missing_ok=True)
                self.db.log_activity(
                    "UPLOAD", "FAILED", session.user_id, session.username, transfer.virtual_path,
                    f"Incomplete transfer: {transfer.bytes_received}/{transfer.expected_size} bytes",
                )
                raise FileOperationError(
                    f"Incomplete upload: received {transfer.bytes_received} of {transfer.expected_size} bytes",
                    ErrorCode.TRANSFER_INTERRUPTED,
                )

            actual_sha = transfer.hasher.hexdigest().lower()
            if actual_sha != transfer.expected_sha256:
                transfer.temp_path.unlink(missing_ok=True)
                self.db.log_activity(
                    "UPLOAD", "FAILED", session.user_id, session.username, transfer.virtual_path,
                    "SHA-256 integrity mismatch",
                )
                raise FileOperationError(
                    "Upload integrity check failed (SHA-256 mismatch)",
                    ErrorCode.CHECKSUM_MISMATCH,
                )

            dest_path = safe_resolve_storage_path(self.storage_root, transfer.virtual_path)
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            file_id = generate_id()

            try:
                # Re-check uniqueness before moving file onto disk
                self.db.check_file_creatable(transfer.folder_id, transfer.filename)
                os.replace(transfer.temp_path, dest_path)
                rel_path = str(dest_path.relative_to(self.storage_root)).replace("\\", "/")
                record = self.db.create_file_record(
                    file_id=file_id,
                    filename=transfer.filename,
                    folder_id=transfer.folder_id,
                    virtual_path=transfer.virtual_path,
                    relative_storage_path=rel_path,
                    file_size=transfer.bytes_received,
                    file_type=extract_file_type(transfer.filename),
                    source_created_at=transfer.source_created_at,
                    sha256=actual_sha,
                    uploader_id=transfer.user_id,
                    uploader_username=transfer.username,
                    password_rec=transfer.password_hash_record,
                )
            except DuplicateResourceError as exc:
                transfer.temp_path.unlink(missing_ok=True)
                # Only remove dest_path if we actually just moved it (no existing DB record? wait: if DB check failed before os.replace, dest_path wasn't overwritten; if DB insert failed after os.replace, unlink dest_path)
                if not self.db.get_file_by_path(transfer.virtual_path):
                    dest_path.unlink(missing_ok=True)
                raise FileOperationError(str(exc), ErrorCode.ALREADY_EXISTS) from exc
            except OSError as exc:
                transfer.temp_path.unlink(missing_ok=True)
                raise FileOperationError(f"Failed to finalize stored file: {exc}", ErrorCode.STORAGE_ERROR) from exc

        if transfer.password_hash_record is not None:
            self.user_manager.unlock_file(session.session_id, file_id)

        self.db.log_activity(
            "UPLOAD", "SUCCESS", session.user_id, session.username, transfer.virtual_path,
            f"Size={transfer.bytes_received}",
        )
        self.logger.info(
            "Upload completed '%s' (%d bytes) by '%s'",
            transfer.virtual_path,
            transfer.bytes_received,
            session.username,
        )
        return self._format_file_metadata(record)

    def cancel_upload(self, transfer_id: str) -> None:
        with self._uploads_lock:
            transfer = self._active_uploads.pop(transfer_id, None)
        if transfer is not None:
            self._cleanup_upload(transfer)

    def cleanup_session_uploads(self, session_id: str) -> int:
        """Remove any incomplete upload temporary files belonging to a disconnected session."""
        with self._uploads_lock:
            matching = [tid for tid, t in self._active_uploads.items() if t.session_id == session_id]
            transfers = [self._active_uploads.pop(tid) for tid in matching]
        for transfer in transfers:
            self._cleanup_upload(transfer)
        return len(transfers)

    def _cleanup_upload(self, transfer: UploadTransfer) -> None:
        with transfer.lock:
            try:
                transfer.file_handle.close()
            except OSError:
                pass
            transfer.temp_path.unlink(missing_ok=True)
            self.logger.info("Cleaned up incomplete upload '%s' (%s)", transfer.virtual_path, transfer.transfer_id)

    def prepare_download(
        self,
        session: UserSession,
        file_path: str,
        password: str | None = None,
    ) -> tuple[dict[str, Any], Path]:
        """Validate access and return ``(metadata, disk_path)`` for downloading."""
        file_rec = self.ensure_file_access(session, file_path, provided_password=password)
        disk_path = safe_resolve_storage_path(self.storage_root, file_rec["virtual_path"])
        if not disk_path.exists() or not disk_path.is_file():
            raise FileOperationError(
                f"Stored file missing on server: {file_rec['virtual_path']}",
                ErrorCode.NOT_FOUND,
            )
        return self._format_file_metadata(file_rec), disk_path

    def get_metadata(
        self,
        session: UserSession,
        file_path: str,
        password: str | None = None,
    ) -> dict[str, Any]:
        """Return full metadata for an authorized file."""
        file_rec = self.ensure_file_access(session, file_path, provided_password=password)
        return self._format_file_metadata(file_rec)

    def delete_file(
        self,
        session: UserSession,
        file_path: str,
        password: str | None = None,
    ) -> dict[str, Any]:
        """Delete a file after verifying ancestor access, ownership, and file password."""
        norm_path = self._safe_norm_path(file_path, allow_root=False)
        file_rec = self.db.get_file_by_path(norm_path)
        if file_rec is None:
            raise FileOperationError(f"File not found: {norm_path}", ErrorCode.NOT_FOUND)

        self.ensure_folder_access(session, file_rec["folder_path"])
        if int(file_rec["uploader_id"]) != session.user_id:
            self.db.log_activity(
                "DELETE_FILE", "DENIED", session.user_id, session.username, norm_path,
                "Non-owner deletion attempt",
            )
            raise FileOperationError(
                "Only the file owner can delete this file.",
                ErrorCode.ACCESS_DENIED,
            )

        self.ensure_file_access(session, norm_path, provided_password=password)
        disk_path = safe_resolve_storage_path(self.storage_root, norm_path)
        deleted = self.db.delete_file(file_rec["id"])
        disk_path.unlink(missing_ok=True)
        self.user_manager.invalidate_resource_unlocks("file", file_rec["id"])

        self.db.log_activity("DELETE_FILE", "SUCCESS", session.user_id, session.username, norm_path)
        self.logger.info("File deleted '%s' by '%s'", norm_path, session.username)
        return {
            "virtual_path": norm_path,
            "folder_path": file_rec["folder_path"],
            "filename": deleted["filename"],
            "file_id": deleted["id"],
        }

    def delete_folder(
        self,
        session: UserSession,
        folder_path: str,
        recursive: bool = False,
        password: str | None = None,
    ) -> dict[str, Any]:
        """Delete a folder (recursively if requested) after verifying ownership and passwords."""
        norm_path = self._safe_norm_path(folder_path, allow_root=False)
        folder = self.ensure_folder_access(session, norm_path, provided_password=password)

        subfolders, files = self.db.get_folder_subtree(int(folder["id"]))
        if not recursive and (len(subfolders) > 1 or len(files) > 0):
            raise FileOperationError(
                "Folder is not empty; confirm recursive deletion to proceed.",
                ErrorCode.FOLDER_NOT_EMPTY,
            )

        # Verify ownership and unlocked protection across the entire subtree before deleting anything
        for d in subfolders:
            if d["owner_id"] != session.user_id:
                raise FileOperationError(
                    f"Cannot delete folder {norm_path}: contains subfolder {d['virtual_path']} owned by another user.",
                    ErrorCode.ACCESS_DENIED,
                )
            if d["is_protected"] and not self.user_manager.is_folder_unlocked(session.session_id, int(d["id"])):
                raise ResourcePasswordRequiredError("folder", d["virtual_path"])

        for f in files:
            if int(f["uploader_id"]) != session.user_id:
                raise FileOperationError(
                    f"Cannot delete folder {norm_path}: contains file {f['virtual_path']} owned by another user.",
                    ErrorCode.ACCESS_DENIED,
                )
            if f["is_protected"] and not self.user_manager.is_file_unlocked(session.session_id, f["id"]):
                raise ResourcePasswordRequiredError("file", f["virtual_path"])

        disk_path = safe_resolve_storage_path(self.storage_root, norm_path)
        try:
            del_folders, del_files = self.db.delete_folder(int(folder["id"]), recursive=recursive)
        except FolderNotEmptyError as exc:
            raise FileOperationError(str(exc), ErrorCode.FOLDER_NOT_EMPTY) from exc

        for f in del_files:
            self.user_manager.invalidate_resource_unlocks("file", f["id"])
        for d in del_folders:
            self.user_manager.invalidate_resource_unlocks("folder", str(d["id"]))

        if disk_path.exists():
            if recursive:
                shutil.rmtree(disk_path)
            else:
                disk_path.rmdir()

        parent_path, folder_name = split_virtual_path(norm_path)
        self.db.log_activity(
            "DELETE_FOLDER", "SUCCESS", session.user_id, session.username, norm_path,
            f"recursive={recursive}",
        )
        self.logger.info("Folder deleted '%s' (recursive=%s) by '%s'", norm_path, recursive, session.username)
        return {
            "virtual_path": norm_path,
            "parent_path": parent_path,
            "name": folder_name,
            "deleted_folder_count": len(del_folders),
            "deleted_file_count": len(del_files),
        }

    # ------------------------------------------------------------------
    # Search
    # ------------------------------------------------------------------

    def search(self, session: UserSession, filters: dict[str, Any]) -> list[dict[str, Any]]:
        """Search files while strictly hiding entries inside locked protected folders."""
        folder_filter = filters.get("folder_path")
        if folder_filter:
            folder_filter = self._safe_norm_path(folder_filter, allow_root=True)

        min_size = filters.get("min_size")
        max_size = filters.get("max_size")
        if min_size is not None and min_size != "":
            min_size = int(min_size)
        else:
            min_size = None
        if max_size is not None and max_size != "":
            max_size = int(max_size)
        else:
            max_size = None

        raw_results = self.db.search_files(
            filename=filters.get("filename"),
            file_type=filters.get("file_type"),
            uploader=filters.get("uploader"),
            min_size=min_size,
            max_size=max_size,
            date_from=filters.get("date_from"),
            date_to=filters.get("date_to"),
            folder_path=folder_filter,
        )

        visible: list[dict[str, Any]] = []
        for row in raw_results:
            if not self.is_path_accessible_without_prompt(session, row["folder_path"]):
                continue
            visible.append(self._format_file_listing_item(row))

        self.db.log_activity(
            "SEARCH", "SUCCESS", session.user_id, session.username,
            folder_filter or "/", f"matches={len(visible)}",
        )
        return visible

    # ------------------------------------------------------------------
    # Resource password management
    # ------------------------------------------------------------------

    def set_password(
        self,
        session: UserSession,
        resource_type: str,
        path: str,
        new_password: str,
        old_password: str | None = None,
    ) -> dict[str, Any]:
        validate_password_policy(new_password, min_length=4)
        res_type, res_id, norm_path = self._resolve_owned_resource(session, resource_type, path)

        existing = self.db.get_resource_password(res_type, res_id)
        if existing is not None:
            if not old_password or not verify_password(
                old_password, existing["password_hash"], existing["salt"], int(existing["iterations"])
            ):
                raise FileOperationError(
                    "Current resource password is required and must match to change the password.",
                    ErrorCode.WRONG_RESOURCE_PASSWORD,
                )

        pw_rec = hash_password(new_password, iterations=self.hash_iterations)
        self.db.set_resource_password(res_type, res_id, pw_rec, session.user_id)
        self.user_manager.invalidate_resource_unlocks(res_type, res_id)
        if res_type == "folder":
            self.user_manager.unlock_folder(session.session_id, int(res_id))
        else:
            self.user_manager.unlock_file(session.session_id, res_id)

        self.db.log_activity("SET_PASSWORD", "SUCCESS", session.user_id, session.username, norm_path)
        return {"resource_type": res_type, "path": norm_path, "is_protected": True}

    def verify_resource_password(
        self,
        session: UserSession,
        resource_type: str,
        path: str,
        password: str,
    ) -> dict[str, Any]:
        if resource_type == "folder":
            folder = self.ensure_folder_access(session, path, provided_password=password)
            return {"resource_type": "folder", "path": folder["virtual_path"], "unlocked": True}
        if resource_type == "file":
            file_rec = self.ensure_file_access(session, path, provided_password=password)
            return {"resource_type": "file", "path": file_rec["virtual_path"], "unlocked": True}
        raise FileOperationError("resource_type must be 'file' or 'folder'", ErrorCode.INVALID_MESSAGE)

    def remove_password(
        self,
        session: UserSession,
        resource_type: str,
        path: str,
        current_password: str,
    ) -> dict[str, Any]:
        res_type, res_id, norm_path = self._resolve_owned_resource(session, resource_type, path)
        existing = self.db.get_resource_password(res_type, res_id)
        if existing is None:
            raise FileOperationError(f"Resource is not password-protected: {norm_path}", ErrorCode.NOT_FOUND)
        if not current_password or not verify_password(
            current_password, existing["password_hash"], existing["salt"], int(existing["iterations"])
        ):
            raise FileOperationError(
                "Current resource password is incorrect.",
                ErrorCode.WRONG_RESOURCE_PASSWORD,
            )

        self.db.remove_resource_password(res_type, res_id)
        self.user_manager.invalidate_resource_unlocks(res_type, res_id)
        self.db.log_activity("REMOVE_PASSWORD", "SUCCESS", session.user_id, session.username, norm_path)
        return {"resource_type": res_type, "path": norm_path, "is_protected": False}

    def _resolve_owned_resource(
        self,
        session: UserSession,
        resource_type: str,
        path: str,
    ) -> tuple[str, str, str]:
        if resource_type == "folder":
            norm = self._safe_norm_path(path, allow_root=False)
            folder = self.db.get_folder_by_path(norm)
            if folder is None:
                raise FileOperationError(f"Folder not found: {norm}", ErrorCode.NOT_FOUND)
            if folder["owner_id"] != session.user_id:
                raise FileOperationError("Only the folder owner can manage its password.", ErrorCode.ACCESS_DENIED)
            return "folder", str(folder["id"]), norm
        if resource_type == "file":
            norm = self._safe_norm_path(path, allow_root=False)
            file_rec = self.db.get_file_by_path(norm)
            if file_rec is None:
                raise FileOperationError(f"File not found: {norm}", ErrorCode.NOT_FOUND)
            if int(file_rec["uploader_id"]) != session.user_id:
                raise FileOperationError("Only the file owner can manage its password.", ErrorCode.ACCESS_DENIED)
            return "file", str(file_rec["id"]), norm
        raise FileOperationError("resource_type must be 'file' or 'folder'", ErrorCode.INVALID_MESSAGE)

    # ------------------------------------------------------------------
    # Formatting helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _format_file_listing_item(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "file_id": row["id"],
            "filename": row["filename"],
            "file_type": row["file_type"],
            "file_size": row["file_size"],
            "source_created_at": row["source_created_at"],
            "uploaded_at": row["uploaded_at"],
            "uploader_username": row["uploader_username"],
            "folder_path": row.get("folder_path", ""),
            "virtual_path": row["virtual_path"],
            "is_protected": bool(row["is_protected"]),
        }

    @staticmethod
    def _format_file_metadata(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "file_id": row["id"],
            "filename": row["filename"],
            "file_type": row["file_type"],
            "file_size": row["file_size"],
            "source_created_at": row["source_created_at"],
            "uploaded_at": row["uploaded_at"],
            "modified_at": row["modified_at"],
            "uploader_username": row["uploader_username"],
            "owner": row["uploader_username"],
            "folder_path": row.get("folder_path", ""),
            "virtual_path": row["virtual_path"],
            "relative_storage_path": row["relative_storage_path"],
            "sha256": row["sha256"],
            "is_protected": bool(row["is_protected"]),
        }
