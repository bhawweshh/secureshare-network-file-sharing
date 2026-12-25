"""User registration, authentication, and thread-safe active session tracking."""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field

from common.protocol import generate_id
from common.utilities import utc_now_iso, validate_username
from server.database import DatabaseManager, DuplicateResourceError
from server.security import (
    AuthRateLimiter,
    hash_password,
    validate_password_policy,
    verify_password,
)


class AuthenticationError(Exception):
    """Raised on invalid credentials or locked accounts."""

    def __init__(self, message: str, locked: bool = False) -> None:
        super().__init__(message)
        self.locked = locked


@dataclass
class UserSession:
    """Represents an authenticated client connection session."""

    session_id: str
    user_id: int
    username: str
    client_addr: str
    connected_at: str = field(default_factory=utc_now_iso)
    unlocked_folders: set[int] = field(default_factory=set)
    unlocked_files: set[str] = field(default_factory=set)


class UserManager:
    """Coordinates user accounts, PBKDF2 verification, and active sessions."""

    def __init__(
        self,
        db: DatabaseManager,
        hash_iterations: int = 200000,
        max_auth_attempts: int = 5,
        auth_lockout_seconds: int = 30,
        logger: logging.Logger | None = None,
    ) -> None:
        self.db = db
        self.hash_iterations = hash_iterations
        self.rate_limiter = AuthRateLimiter(
            max_attempts=max_auth_attempts,
            lockout_seconds=auth_lockout_seconds,
        )
        self.logger = logger or logging.getLogger("secureshare.server")
        self._lock = threading.RLock()
        self._sessions: dict[str, UserSession] = {}

    def register_user(self, username: str, password: str) -> dict[str, object]:
        """Validate and register a new user with a unique username."""
        clean_username = validate_username(username)
        clean_password = validate_password_policy(password, min_length=4)
        password_rec = hash_password(clean_password, iterations=self.hash_iterations)
        user = self.db.create_user(clean_username, password_rec)
        self.db.log_activity(
            action="REGISTER",
            status="SUCCESS",
            user_id=user["id"],
            username=user["username"],
        )
        self.logger.info("Registered new user '%s' (id=%s)", user["username"], user["id"])
        return {
            "user_id": user["id"],
            "username": user["username"],
            "created_at": user["created_at"],
        }

    def login(self, username: str, password: str, client_addr: str) -> UserSession:
        """Authenticate credentials and return a new active ``UserSession``."""
        clean_username = validate_username(username)
        rate_key = f"login:{clean_username.lower()}"
        allowed, retry_after = self.rate_limiter.check_allowed(rate_key)
        if not allowed:
            self.db.log_activity(
                action="LOGIN",
                status="LOCKED",
                username=clean_username,
                details=f"Rate-limited from {client_addr}",
            )
            raise AuthenticationError(
                f"Too many failed login attempts. Try again in {retry_after} seconds.",
                locked=True,
            )

        user = self.db.get_user_by_username(clean_username)
        if user is None or not verify_password(
            password,
            user["password_hash"],
            user["salt"],
            int(user["iterations"]),
        ):
            is_locked, retry_after = self.rate_limiter.record_failure(rate_key)
            self.db.log_activity(
                action="LOGIN",
                status="FAILED",
                username=clean_username,
                details=f"Invalid credentials from {client_addr}",
            )
            self.logger.warning("Failed login attempt for '%s' from %s", clean_username, client_addr)
            if is_locked:
                raise AuthenticationError(
                    f"Invalid credentials. Account temporarily locked for {retry_after} seconds.",
                    locked=True,
                )
            raise AuthenticationError("Invalid username or password.")

        self.rate_limiter.record_success(rate_key)
        self.db.update_user_last_login(int(user["id"]))

        session = UserSession(
            session_id=generate_id(),
            user_id=int(user["id"]),
            username=str(user["username"]),
            client_addr=client_addr,
        )
        with self._lock:
            self._sessions[session.session_id] = session

        self.db.log_activity(
            action="LOGIN",
            status="SUCCESS",
            user_id=session.user_id,
            username=session.username,
            details=f"Session {session.session_id} from {client_addr}",
        )
        self.logger.info(
            "User '%s' logged in (session=%s, addr=%s)",
            session.username,
            session.session_id,
            client_addr,
        )
        return session

    def logout(self, session_id: str | None) -> UserSession | None:
        """Remove and return an active session if present."""
        if not session_id:
            return None
        with self._lock:
            session = self._sessions.pop(session_id, None)
        if session is not None:
            self.db.log_activity(
                action="LOGOUT",
                status="SUCCESS",
                user_id=session.user_id,
                username=session.username,
                details=f"Session {session_id}",
            )
            self.logger.info("User '%s' logged out (session=%s)", session.username, session_id)
        return session

    def get_session(self, session_id: str | None) -> UserSession | None:
        if not session_id:
            return None
        with self._lock:
            return self._sessions.get(session_id)

    def active_session_count(self) -> int:
        with self._lock:
            return len(self._sessions)

    def unlock_folder(self, session_id: str, folder_id: int) -> None:
        with self._lock:
            session = self._sessions.get(session_id)
            if session is not None:
                session.unlocked_folders.add(int(folder_id))

    def unlock_file(self, session_id: str, file_id: str) -> None:
        with self._lock:
            session = self._sessions.get(session_id)
            if session is not None:
                session.unlocked_files.add(str(file_id))

    def is_folder_unlocked(self, session_id: str, folder_id: int) -> bool:
        with self._lock:
            session = self._sessions.get(session_id)
            return session is not None and int(folder_id) in session.unlocked_folders

    def is_file_unlocked(self, session_id: str, file_id: str) -> bool:
        with self._lock:
            session = self._sessions.get(session_id)
            return session is not None and str(file_id) in session.unlocked_files

    def invalidate_resource_unlocks(self, resource_type: str, resource_id: str) -> None:
        """Revoke cached unlocks across all active sessions when protection changes."""
        with self._lock:
            for session in self._sessions.values():
                if resource_type == "folder":
                    session.unlocked_folders.discard(int(resource_id))
                elif resource_type == "file":
                    session.unlocked_files.discard(str(resource_id))
