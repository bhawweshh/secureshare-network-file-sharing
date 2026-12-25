"""Shared path sanitisation, hashing, logging, and timestamp utilities."""

from __future__ import annotations

import hashlib
import logging
from logging.handlers import RotatingFileHandler
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Tuple

from common.constants import WINDOWS_RESERVED_NAMES

# Allowed username characters: 3-32 alphanumeric, underscore, hyphen
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,32}$")
# Characters forbidden in filenames and folder names across Windows/Linux/macOS
FORBIDDEN_NAME_CHARS = set('<>:"/\\|?*')


class PathValidationError(ValueError):
    """Raised when a virtual path or filename fails security or syntax checks."""


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted in ISO-8601."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def format_timestamp(ts: float | None) -> str:
    """Convert a UNIX epoch timestamp into a UTC ISO-8601 string."""
    if ts is None:
        return utc_now_iso()
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_source_creation_time(local_path: str | Path) -> str:
    """Return the best available source creation timestamp for a local file.

    On Windows and macOS (Python 3.12+), ``st_birthtime`` provides file creation
    time. On Linux filesystems or environments without ``st_birthtime``, this
    falls back to ``st_mtime`` because POSIX ``st_ctime`` records inode metadata
    change time rather than true creation time.
    """
    st = os.stat(local_path)
    birthtime = getattr(st, "st_birthtime", None)
    if birthtime is not None:
        return format_timestamp(birthtime)
    return format_timestamp(st.st_mtime)


def compute_sha256(file_path: str | Path, chunk_size: int = 65536) -> str:
    """Compute hex SHA-256 digest of a file incrementally without loading it into memory."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def extract_file_type(filename: str) -> str:
    """Return lowercase file extension without leading dot, or 'none' if absent."""
    suffix = Path(filename).suffix.lower().lstrip(".")
    return suffix if suffix else "none"


def validate_username(username: str) -> str:
    """Validate and return a clean username."""
    if not isinstance(username, str) or not USERNAME_PATTERN.match(username):
        raise ValueError(
            "Username must be 3-32 characters using letters, digits, underscores, or hyphens."
        )
    return username


def validate_resource_name(name: str) -> str:
    """Validate a single filename or folder name against traversal and OS issues."""
    if not isinstance(name, str):
        raise PathValidationError("Name must be a string")
    cleaned = name.strip()
    if not cleaned or cleaned != name:
        raise PathValidationError("Name cannot be empty or have leading/trailing whitespace")
    if cleaned in (".", ".."):
        raise PathValidationError("Relative path segments '.' and '..' are forbidden")
    if len(cleaned) > 128:
        raise PathValidationError("Name exceeds maximum length of 128 characters")
    if any(ord(ch) < 32 for ch in cleaned):
        raise PathValidationError("Name contains forbidden control characters")
    if any(ch in FORBIDDEN_NAME_CHARS for ch in cleaned):
        raise PathValidationError("Name contains forbidden path characters")
    if cleaned.endswith("."):
        raise PathValidationError("Name cannot end with a trailing dot")
    stem = cleaned.split(".")[0].upper()
    if stem in WINDOWS_RESERVED_NAMES:
        raise PathValidationError(f"Name {cleaned!r} uses a reserved system name")
    return cleaned


def normalize_virtual_path(raw_path: str | None, allow_root: bool = True) -> str:
    """Validate and normalize a virtual path into canonical POSIX-style form.

    Examples:
        ``""`` or ``"/"`` -> ``"/"``
        ``"Documents/University/"`` -> ``"/Documents/University"``
    """
    if raw_path is None or raw_path == "" or raw_path == "/":
        if not allow_root:
            raise PathValidationError("Root path '/' is not valid for this operation")
        return "/"
    if not isinstance(raw_path, str):
        raise PathValidationError("Path must be a string")
    if "\x00" in raw_path:
        raise PathValidationError("Null byte detected in path")
    if "\\" in raw_path:
        raise PathValidationError("Backslashes are not permitted in virtual paths")
    if re.match(r"^[A-Za-z]:", raw_path):
        raise PathValidationError("Drive-qualified paths are not permitted")

    parts = [p for p in raw_path.split("/") if p != ""]
    if not parts:
        if not allow_root:
            raise PathValidationError("Root path '/' is not valid for this operation")
        return "/"

    validated_parts = [validate_resource_name(part) for part in parts]
    return "/" + "/".join(validated_parts)


def split_virtual_path(virtual_path: str) -> Tuple[str, str]:
    """Split a non-root normalized virtual path into ``(parent_path, name)``."""
    norm = normalize_virtual_path(virtual_path, allow_root=False)
    idx = norm.rfind("/")
    parent = norm[:idx] if idx > 0 else "/"
    name = norm[idx + 1 :]
    return parent, name


def ancestor_folder_paths(folder_virtual_path: str) -> list[str]:
    """Return ordered folder paths from '/' down to the given folder path."""
    norm = normalize_virtual_path(folder_virtual_path, allow_root=True)
    if norm == "/":
        return ["/"]
    parts = norm.strip("/").split("/")
    paths = ["/"]
    current = ""
    for part in parts:
        current = f"{current}/{part}"
        paths.append(current)
    return paths


def safe_resolve_storage_path(storage_root: str | Path, virtual_path: str) -> Path:
    """Resolve a validated virtual path inside ``storage_root`` preventing traversal and symlink escapes."""
    root = Path(storage_root).resolve()
    norm = normalize_virtual_path(virtual_path, allow_root=True)
    if norm == "/":
        return root

    current = root
    for segment in norm.strip("/").split("/"):
        current = current / segment
        if current.exists() and current.is_symlink():
            raise PathValidationError("Symbolic links are not permitted in storage")

    resolved = current.resolve()
    if not resolved.is_relative_to(root):
        raise PathValidationError("Resolved path escapes storage root")
    return resolved


def format_bytes(num_bytes: int) -> str:
    """Format byte counts for human-readable GUI display."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    value = float(num_bytes)
    for unit in ("KB", "MB", "GB", "TB"):
        value /= 1024.0
        if value < 1024.0:
            return f"{value:.2f} {unit}"
    return f"{value:.2f} PB"


def setup_logger(
    name: str,
    log_dir: str | Path,
    filename: str,
    level: str = "INFO",
    console: bool = True,
) -> logging.Logger:
    """Configure a rotating file logger (and optional console handler)."""
    log_path = Path(log_dir)
    log_path.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False

    # Avoid duplicate handlers if called multiple times in tests
    if logger.handlers:
        return logger

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(name)s | %(threadName)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = RotatingFileHandler(
        log_path / filename,
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    if console:
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(formatter)
        logger.addHandler(stream_handler)

    return logger
