"""Client-side chunked file upload and download manager with integrity verification."""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

from common.constants import Command
from common.protocol import generate_id
from common.utilities import compute_sha256, get_source_creation_time
from client.network_client import ActiveDownload, NetworkClient


class TransferCancelledError(Exception):
    """Raised when an upload or download is explicitly cancelled."""


class TransferManager:
    """Coordinates chunked binary transfers and SHA-256 verification."""

    def __init__(self, client: NetworkClient) -> None:
        self.client = client

    def upload_file(
        self,
        local_path: str | Path,
        remote_folder: str = "/",
        password: str | None = None,
        progress_cb: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Upload a local file in chunks, reporting progress and verifying SHA-256."""
        src = Path(local_path)
        if not src.exists() or not src.is_file():
            raise FileNotFoundError(f"Local file not found: {src}")

        file_size = src.stat().st_size
        sha256_hex = compute_sha256(src, chunk_size=self.client.config.chunk_size)
        source_created_at = get_source_creation_time(src)
        transfer_id = generate_id()

        init_payload: dict[str, Any] = {
            "action": "INIT",
            "folder_path": remote_folder,
            "filename": src.name,
            "file_size": file_size,
            "sha256": sha256_hex,
            "source_created_at": source_created_at,
            "transfer_id": transfer_id,
        }
        if password:
            init_payload["password"] = password

        server_progress_events: list[dict[str, Any]] = []

        def _on_server_progress(msg: dict[str, Any]) -> None:
            p = dict(msg.get("payload") or {})
            p["transfer_id"] = transfer_id
            server_progress_events.append(p)
            if progress_cb is not None:
                progress_cb(p)

        self.client.register_progress_listener(transfer_id, _on_server_progress)
        try:
            init_resp = self.client.send_request(
                Command.UPLOAD,
                payload=init_payload,
                transfer_id=transfer_id,
            )
            chunk_size = int(init_resp["payload"].get("chunk_size") or self.client.config.chunk_size)

            started = time.monotonic()
            sent = 0
            chunk_index = 0
            with open(src, "rb") as handle:
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        self.client.send_request(
                            Command.UPLOAD,
                            payload={"action": "CANCEL", "transfer_id": transfer_id},
                            transfer_id=transfer_id,
                        )
                        raise TransferCancelledError("Upload cancelled by user")

                    data = handle.read(chunk_size)
                    if not data:
                        break
                    self.client.send_chunk(transfer_id, chunk_index, data)
                    sent += len(data)
                    chunk_index += 1

                    if progress_cb is not None:
                        elapsed = max(0.001, time.monotonic() - started)
                        pct = 100.0 if file_size == 0 else min(100.0, (sent / file_size) * 100.0)
                        progress_cb({
                            "transfer_id": transfer_id,
                            "transfer_type": "UPLOAD",
                            "filename": src.name,
                            "bytes_transferred": sent,
                            "total_bytes": file_size,
                            "percent": round(pct, 2),
                            "speed_bps": round(sent / elapsed, 2),
                            "status": "IN_PROGRESS",
                        })

            complete_resp = self.client.send_request(
                Command.UPLOAD,
                payload={"action": "COMPLETE", "transfer_id": transfer_id},
                transfer_id=transfer_id,
                timeout=30.0,
            )
            meta = complete_resp["payload"]["file"]
            if progress_cb is not None:
                elapsed = max(0.001, time.monotonic() - started)
                progress_cb({
                    "transfer_id": transfer_id,
                    "transfer_type": "UPLOAD",
                    "filename": src.name,
                    "bytes_transferred": file_size,
                    "total_bytes": file_size,
                    "percent": 100.0,
                    "speed_bps": round(file_size / elapsed, 2),
                    "status": "COMPLETED",
                })
            return meta
        except Exception as exc:
            if progress_cb is not None:
                progress_cb({
                    "transfer_id": transfer_id,
                    "transfer_type": "UPLOAD",
                    "filename": src.name,
                    "bytes_transferred": 0,
                    "total_bytes": file_size,
                    "percent": 0.0,
                    "speed_bps": 0.0,
                    "status": "FAILED",
                    "error_message": str(exc),
                })
            raise
        finally:
            self.client.unregister_progress_listener(transfer_id)

    def download_file(
        self,
        remote_path: str,
        local_dest_path: str | Path,
        password: str | None = None,
        overwrite: bool = False,
        progress_cb: Callable[[dict[str, Any]], None] | None = None,
        cancel_event: threading.Event | None = None,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        """Download a remote file in chunks, verifying size and SHA-256 checksum."""
        dest = Path(local_dest_path)
        if dest.exists() and not overwrite:
            raise FileExistsError(f"Destination file already exists: {dest}")

        dest.parent.mkdir(parents=True, exist_ok=True)
        if cancel_event is not None and cancel_event.is_set():
            raise TransferCancelledError("Download cancelled by user")

        transfer_id = generate_id()
        temp_path = dest.parent / f"{dest.name}.{transfer_id[:8]}.part"

        handle = open(temp_path, "wb")
        dl = ActiveDownload(
            transfer_id=transfer_id,
            temp_path=temp_path,
            file_handle=handle,
            filename=Path(remote_path).name,
            progress_cb=progress_cb,
        )
        self.client.register_download(dl)

        try:
            req_payload: dict[str, Any] = {"action": "INIT", "transfer_id": transfer_id}
            if password is not None:
                req_payload["password"] = password

            resp = self.client.send_request(
                Command.DOWNLOAD,
                payload=req_payload,
                path=remote_path,
                transfer_id=transfer_id,
            )
            meta = resp["payload"]["file"]
            expected_size = int(meta["file_size"])
            expected_sha = str(meta["sha256"]).lower()
            with dl.lock:
                dl.expected_size = expected_size
                dl.expected_sha256 = expected_sha
                dl.filename = meta["filename"]

            # Wait for stream completion while allowing cancellation checks
            deadline = time.monotonic() + timeout
            while not dl.done_event.wait(timeout=0.15):
                if cancel_event is not None and cancel_event.is_set():
                    try:
                        self.client.send_request(
                            Command.DOWNLOAD,
                            payload={"action": "CANCEL", "transfer_id": transfer_id},
                            transfer_id=transfer_id,
                        )
                    except Exception:
                        pass
                    raise TransferCancelledError("Download cancelled by user")
                if time.monotonic() > deadline:
                    raise TimeoutError("Timed out waiting for file download stream")

            with dl.lock:
                try:
                    dl.file_handle.flush()
                    dl.file_handle.close()
                except OSError:
                    pass

                if dl.error is not None:
                    raise RuntimeError(dl.error)
                if dl.bytes_received != expected_size:
                    raise RuntimeError(
                        f"Incomplete download: received {dl.bytes_received} of {expected_size} bytes"
                    )
                actual_sha = dl.hasher.hexdigest().lower()
                if actual_sha != expected_sha:
                    raise ValueError(
                        f"SHA-256 checksum mismatch (expected {expected_sha}, got {actual_sha})"
                    )

            os.replace(temp_path, dest)
            if progress_cb is not None:
                elapsed = max(0.001, time.monotonic() - dl.started_at)
                progress_cb({
                    "transfer_id": transfer_id,
                    "transfer_type": "DOWNLOAD",
                    "filename": meta["filename"],
                    "bytes_transferred": expected_size,
                    "total_bytes": expected_size,
                    "percent": 100.0,
                    "speed_bps": round(expected_size / elapsed, 2),
                    "status": "COMPLETED",
                })
            return meta
        except Exception as exc:
            try:
                handle.close()
            except OSError:
                pass
            temp_path.unlink(missing_ok=True)
            if progress_cb is not None:
                progress_cb({
                    "transfer_id": transfer_id,
                    "transfer_type": "DOWNLOAD",
                    "filename": dl.filename,
                    "bytes_transferred": dl.bytes_received,
                    "total_bytes": dl.expected_size or 0,
                    "percent": 0.0,
                    "speed_bps": 0.0,
                    "status": "FAILED",
                    "error_message": str(exc),
                })
            raise
        finally:
            self.client.unregister_download(transfer_id)
