"""Thread-safe client notification queue and message formatting."""

from __future__ import annotations

import queue
from datetime import datetime
from typing import Any

from common.constants import NotificationEvent

REFRESH_TRIGGER_EVENTS = frozenset({
    NotificationEvent.FILE_UPLOADED.value,
    NotificationEvent.FILE_CREATED.value,
    NotificationEvent.FILE_DELETED.value,
    NotificationEvent.FOLDER_CREATED.value,
    NotificationEvent.FOLDER_DELETED.value,
    NotificationEvent.PASSWORD_UPDATED.value,
})


class NotificationHandler:
    """Buffers server-pushed notifications for thread-safe GUI or test consumption."""

    def __init__(self) -> None:
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue()
        self._history: list[dict[str, Any]] = []

    def push(self, notification_msg: dict[str, Any]) -> None:
        """Enqueue an incoming server NOTIFICATION message."""
        self._history.append(notification_msg)
        self._queue.put(notification_msg)

    def push_local_status(self, event: str, text: str) -> None:
        """Enqueue a local client status event (e.g., unexpected disconnect)."""
        msg = {
            "command": "NOTIFICATION",
            "timestamp": datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
            "path": "",
            "payload": {"event": event, "local_text": text},
        }
        self._history.append(msg)
        self._queue.put(msg)

    def drain(self) -> list[dict[str, Any]]:
        """Non-blockingly drain all pending notifications in arrival order."""
        items: list[dict[str, Any]] = []
        while True:
            try:
                items.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return items

    def get_history(self) -> list[dict[str, Any]]:
        return list(self._history)

    @staticmethod
    def should_refresh_listing(notification_msg: dict[str, Any]) -> bool:
        payload = notification_msg.get("payload") or {}
        return payload.get("event") in REFRESH_TRIGGER_EVENTS

    @staticmethod
    def format_notification(notification_msg: dict[str, Any]) -> str:
        """Format a notification dict into a timestamped human-readable line."""
        payload = notification_msg.get("payload") or {}
        event = str(payload.get("event", "EVENT"))
        ts = str(notification_msg.get("timestamp", ""))
        hhmmss = ts[11:19] if len(ts) >= 19 else datetime.now().strftime("%H:%M:%S")
        path = notification_msg.get("path") or ""
        actor = payload.get("actor") or notification_msg.get("username") or "system"

        if "local_text" in payload:
            return f"[{hhmmss}] {payload['local_text']}"
        if event == NotificationEvent.FILE_UPLOADED.value:
            return f"[{hhmmss}] File uploaded: {path} (by {actor})"
        if event == NotificationEvent.FILE_CREATED.value:
            return f"[{hhmmss}] File created: {path} (by {actor})"
        if event == NotificationEvent.FILE_DELETED.value:
            return f"[{hhmmss}] File deleted: {path} (by {actor})"
        if event == NotificationEvent.FOLDER_CREATED.value:
            return f"[{hhmmss}] Folder created: {path} (by {actor})"
        if event == NotificationEvent.FOLDER_DELETED.value:
            return f"[{hhmmss}] Folder deleted: {path} (by {actor})"
        if event == NotificationEvent.UPLOAD_COMPLETED.value:
            return f"[{hhmmss}] Upload completed: {path}"
        if event == NotificationEvent.DOWNLOAD_COMPLETED.value:
            return f"[{hhmmss}] Download completed: {path}"
        if event == NotificationEvent.TRANSFER_FAILED.value:
            return f"[{hhmmss}] Transfer failed: {payload.get('error', 'unknown error')}"
        if event == NotificationEvent.PASSWORD_UPDATED.value:
            protected = payload.get("is_protected")
            state = "protected" if protected else "unprotected"
            return f"[{hhmmss}] Security updated ({state}): {path} (by {actor})"
        return f"[{hhmmss}] {event}: {path}"
