"""Integration tests: lifecycle, auth, notifications, progress, interrupted transfers (T01-T06, T30-T36, T40)."""

from __future__ import annotations

import threading
import time
import unittest
from typing import Any

from client.network_client import ClientRequestError
from client.transfer_manager import TransferCancelledError
from common.constants import Command
from tests.helpers import IsolatedTestCluster


class TestIntegration(unittest.TestCase):
    """End-to-end client-server integration tests over real TLS sockets."""

    def setUp(self) -> None:
        self.cluster = IsolatedTestCluster(chunk_size=4096)
        self.cluster.start_server()

    def tearDown(self) -> None:
        self.cluster.cleanup()

    def test_t01_t02_t05_t06_startup_connection_and_auth(self) -> None:
        """T01, T02, T05, T06: Server startup, TLS connection, valid login, and invalid login rejection."""
        assert self.cluster.server is not None
        self.assertIsNotNone(self.cluster.server.bound_address)

        client, _ = self.cluster.create_client()
        info = client.connect()
        self.assertEqual(info["protocol_version"], "1.0")
        client.register("demo_user1", "goodPass1")

        # T06: Invalid credentials rejected
        with self.assertRaises(ClientRequestError) as ctx:
            client.login("demo_user1", "badPass")
        self.assertEqual(ctx.exception.error_code, "INVALID_CREDENTIALS")

        # T05: Valid login succeeds
        login_data = client.login("demo_user1", "goodPass1")
        self.assertEqual(login_data["username"], "demo_user1")
        self.assertTrue(client.is_authenticated)

    def test_t30_t31_realtime_notifications(self) -> None:
        """T30 & T31: Real-time push notifications for file addition and deletion across clients."""
        c1, tm1 = self.cluster.create_connected_user("demo_user1", "pass1234")
        c2, _ = self.cluster.create_connected_user("demo_user2", "pass1234")

        src = self.cluster.temp_dir / "notify_test.txt"
        src.write_bytes(b"hello notifications")
        tm1.upload_file(src, "/")

        # Wait briefly for async server push notification delivery
        deadline = time.monotonic() + 3.0
        events_add: list[str] = []
        while time.monotonic() < deadline:
            for note in c2.notification_handler.drain():
                events_add.append(note["payload"]["event"])
            if "FILE_UPLOADED" in events_add:
                break
            time.sleep(0.05)
        self.assertIn("FILE_UPLOADED", events_add)

        c1.delete_file("/notify_test.txt")
        deadline = time.monotonic() + 3.0
        events_del: list[str] = []
        while time.monotonic() < deadline:
            for note in c2.notification_handler.drain():
                events_del.append(note["payload"]["event"])
            if "FILE_DELETED" in events_del:
                break
            time.sleep(0.05)
        self.assertIn("FILE_DELETED", events_del)

    def test_t32_t33_progress_reporting(self) -> None:
        """T32 & T33: Upload and download report progressive byte counts and COMPLETED status."""
        c1, tm1 = self.cluster.create_connected_user("demo_user1", "pass1234")
        src = self.cluster.temp_dir / "progress.bin"
        src.write_bytes(b"P" * 20000)

        up_events: list[dict[str, Any]] = []
        tm1.upload_file(src, "/", progress_cb=up_events.append)
        self.assertTrue(any(e["status"] == "IN_PROGRESS" for e in up_events))
        self.assertEqual(up_events[-1]["status"], "COMPLETED")
        self.assertEqual(up_events[-1]["percent"], 100.0)

        dl_events: list[dict[str, Any]] = []
        dest = self.cluster.temp_dir / "progress_dl.bin"
        tm1.download_file("/progress.bin", dest, progress_cb=dl_events.append)
        self.assertTrue(any(e["status"] == "IN_PROGRESS" for e in dl_events))
        self.assertEqual(dl_events[-1]["status"], "COMPLETED")
        self.assertEqual(dl_events[-1]["bytes_transferred"], 20000)

    def test_t35_t36_interrupted_upload_and_download_cleanup(self) -> None:
        """T35 & T36: Interrupted upload and cancelled download leave no corrupt files or DB records."""
        c1, tm1 = self.cluster.create_connected_user("demo_user1", "pass1234")

        # T35: Start an upload via INIT, send partial chunk, then abruptly disconnect
        init_resp = c1.send_request(
            Command.UPLOAD,
            payload={
                "action": "INIT",
                "folder_path": "/",
                "filename": "broken_upload.bin",
                "file_size": 10000,
                "sha256": "b" * 64,
            },
        )
        tid = init_resp["payload"]["transfer_id"]
        c1.send_chunk(tid, 0, b"partial")
        time.sleep(0.1)
        c1.disconnect()
        time.sleep(0.2)

        temp_parts = list((self.cluster.temp_dir / "storage" / ".tmp_uploads").glob("*.part"))
        self.assertEqual(temp_parts, [])

        # Reconnect and verify broken_upload.bin is not listed
        c2, tm2 = self.cluster.create_connected_user("demo_user1", "pass1234")
        listing = c2.list_folder("/")
        self.assertEqual(listing["files"], [])

        # T36: Upload valid multi-chunk file, interrupt download mid-stream, verify cleanup
        good_src = self.cluster.temp_dir / "good_big.bin"
        good_src.write_bytes(b"Z" * (1024 * 512))
        tm2.upload_file(good_src, "/")

        dl_dest = self.cluster.temp_dir / "should_not_exist.bin"
        interrupted = False

        def _interrupt_on_first_chunk(prog: dict[str, Any]) -> None:
            nonlocal interrupted
            if not interrupted and prog.get("status") == "IN_PROGRESS" and prog.get("bytes_transferred", 0) > 0:
                interrupted = True
                c2.disconnect()

        with self.assertRaises(Exception):
            tm2.download_file("/good_big.bin", dl_dest, progress_cb=_interrupt_on_first_chunk)
        self.assertTrue(interrupted)
        self.assertFalse(dl_dest.exists())
        leftover_parts = list(self.cluster.temp_dir.glob("*.part"))
        self.assertEqual(leftover_parts, [])

    def test_t40_graceful_server_shutdown(self) -> None:
        """T40: Graceful server shutdown disconnects active clients and closes cleanly."""
        c1, _ = self.cluster.create_connected_user("demo_user1", "pass1234")
        self.assertTrue(c1.is_connected)
        assert self.cluster.server is not None
        self.cluster.server.shutdown()
        time.sleep(0.3)
        self.assertFalse(c1.is_connected)

    def test_t38_end_to_end_server_restart_persistence(self) -> None:
        """T38: Uploaded files, folders, and user accounts survive full server restart."""
        c1, tm1 = self.cluster.create_connected_user("demo_user1", "pass1234")
        c1.create_folders_recursive("/Documents/University/Networking")
        src = self.cluster.temp_dir / "notes.txt"
        src.write_bytes(b"persistent lecture notes")
        tm1.upload_file(src, "/Documents/University/Networking")
        c1.disconnect()

        self.cluster.restart_server()

        c2, tm2 = self.cluster.create_client()
        c2.connect()
        c2.login("demo_user1", "pass1234")
        listing = c2.list_folder("/Documents/University/Networking")
        self.assertEqual(len(listing["files"]), 1)
        self.assertEqual(listing["files"][0]["filename"], "notes.txt")

        out = self.cluster.temp_dir / "restored_notes.txt"
        tm2.download_file("/Documents/University/Networking/notes.txt", out)
        self.assertEqual(out.read_bytes(), b"persistent lecture notes")


if __name__ == "__main__":
    unittest.main()
