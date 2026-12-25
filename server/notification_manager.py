"""Thread-safe server-pushed real-time notification broadcaster."""

from __future__ import annotations

import logging
import threading
from typing import Any, Protocol

from common.protocol import build_notification
from server.file_manager import FileManager
from server.user_manager import UserSession


class ClientSender(Protocol):
    """Minimal interface exposed by a connected client handler for push notifications."""

    @property
    def session(self) -> UserSession | None: ...

    def send_control(self, message: dict[str, Any]) -> None: ...


class NotificationManager:
    """Broadcasts real-time events to authorized connected clients safely."""

    def __init__(self, file_manager: FileManager, logger: logging.Logger | None = None) -> None:
        self.file_manager = file_manager
        self.logger = logger or logging.getLogger("secureshare.server")
        self._lock = threading.Lock()
        self._clients: set[ClientSender] = set()

    def register_client(self, handler: ClientSender) -> None:
        with self._lock:
            self._clients.add(handler)

    def unregister_client(self, handler: ClientSender) -> None:
        with self._lock:
            self._clients.discard(handler)

    def broadcast_resource_event(
        self,
        event: str,
        folder_path: str,
        resource_path: str,
        actor_username: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Push a notification only to authenticated clients authorized to view ``folder_path``."""
        payload = dict(details) if details else {}
        payload["folder_path"] = folder_path
        payload["actor"] = actor_username
        message = build_notification(
            event=event,
            payload=payload,
            path=resource_path,
            username=actor_username,
        )

        with self._lock:
            targets = list(self._clients)

        for client in targets:
            session = client.session
            if session is None:
                continue
            try:
                if not self.file_manager.is_path_accessible_without_prompt(session, folder_path):
                    continue
                client.send_control(message)
            except Exception as exc:
                self.logger.debug("Skipping notification delivery to closed client: %s", exc)

    def notify_session(
        self,
        client: ClientSender,
        event: str,
        resource_path: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Push a private transfer notification to a single client session."""
        session = client.session
        username = session.username if session else None
        message = build_notification(
            event=event,
            payload=details or {},
            path=resource_path,
            username=username,
        )
        try:
            client.send_control(message)
        except Exception as exc:
            self.logger.debug("Failed private notification delivery: %s", exc)
