"""Security utilities: PBKDF2-HMAC-SHA256 hashing, rate limiting, and TLS contexts."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import ssl
import threading
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PasswordHashRecord:
    """Stored PBKDF2 password hash bundle (no plaintext password retained)."""

    password_hash: str
    salt: str
    iterations: int


def validate_password_policy(password: str, min_length: int = 4) -> str:
    """Validate that a password meets basic structural requirements."""
    if not isinstance(password, str):
        raise ValueError("Password must be a string")
    if len(password) < min_length or len(password) > 128:
        raise ValueError(f"Password must be between {min_length} and 128 characters")
    if password.strip() == "":
        raise ValueError("Password cannot consist only of whitespace")
    return password


def hash_password(password: str, iterations: int = 200000) -> PasswordHashRecord:
    """Derive a salted PBKDF2-HMAC-SHA256 hash using a CSPRNG salt."""
    salt_bytes = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, iterations)
    return PasswordHashRecord(
        password_hash=dk.hex(),
        salt=salt_bytes.hex(),
        iterations=iterations,
    )


def verify_password(password: str, stored_hash: str, salt_hex: str, iterations: int) -> bool:
    """Verify a candidate password against stored hash using constant-time comparison."""
    try:
        salt_bytes = bytes.fromhex(salt_hex)
        expected_bytes = bytes.fromhex(stored_hash)
    except ValueError:
        return False
    candidate_bytes = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_bytes,
        iterations,
    )
    return hmac.compare_digest(candidate_bytes, expected_bytes)


class AuthRateLimiter:
    """Thread-safe failure counter and temporary lockout tracker."""

    def __init__(self, max_attempts: int = 5, lockout_seconds: int = 30) -> None:
        self._max_attempts = max_attempts
        self._lockout_seconds = lockout_seconds
        self._lock = threading.Lock()
        self._failures: dict[str, list[float]] = {}
        self._locked_until: dict[str, float] = {}

    def check_allowed(self, key: str) -> tuple[bool, int]:
        """Return ``(allowed, retry_after_seconds)`` for a rate-limit key."""
        now = time.monotonic()
        with self._lock:
            locked_until = self._locked_until.get(key, 0.0)
            if locked_until > now:
                return False, max(1, int(locked_until - now))
            if key in self._locked_until:
                del self._locked_until[key]
                self._failures.pop(key, None)
            return True, 0

    def record_failure(self, key: str) -> tuple[bool, int]:
        """Record a failed attempt and trigger lockout if threshold reached.

        Returns:
            ``(is_now_locked, retry_after_seconds)``
        """
        now = time.monotonic()
        window_start = now - max(60, self._lockout_seconds * 2)
        with self._lock:
            attempts = [t for t in self._failures.get(key, []) if t >= window_start]
            attempts.append(now)
            self._failures[key] = attempts
            if len(attempts) >= self._max_attempts:
                self._locked_until[key] = now + self._lockout_seconds
                self._failures[key] = []
                return True, self._lockout_seconds
            return False, 0

    def record_success(self, key: str) -> None:
        """Clear prior failure history upon successful authentication."""
        with self._lock:
            self._failures.pop(key, None)
            self._locked_until.pop(key, None)


def create_server_ssl_context(cert_path: str | Path, key_path: str | Path) -> ssl.SSLContext:
    """Create a hardened TLS server context requiring TLS 1.2+."""
    cert = Path(cert_path)
    key = Path(key_path)
    if not cert.exists():
        raise FileNotFoundError(f"TLS server certificate not found: {cert}")
    if not key.exists():
        raise FileNotFoundError(f"TLS server private key not found: {key}")

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    return ctx


def create_client_ssl_context(trusted_cert_path: str | Path) -> ssl.SSLContext:
    """Create a TLS client context that strictly verifies server certificates."""
    ca_path = Path(trusted_cert_path)
    if not ca_path.exists():
        raise FileNotFoundError(f"Trusted TLS certificate not found: {ca_path}")

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.load_verify_locations(cafile=str(ca_path))
    return ctx
