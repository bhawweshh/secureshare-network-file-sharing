"""Database persistence, user registration uniqueness, and metadata tests (T03, T04, T13, T38)."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from server.database import DatabaseManager, DuplicateResourceError
from server.security import hash_password
from server.user_manager import UserManager


class TestDatabase(unittest.TestCase):
    """Tests for SQLite schema, constraints, metadata storage, and restart persistence."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="secureshare_db_"))
        self.db_path = self.temp_dir / "secureshare.db"
        self.db = DatabaseManager(self.db_path)
        self.user_manager = UserManager(self.db, hash_iterations=1000)

    def tearDown(self) -> None:
        self.db.close()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_t03_t04_user_registration_and_duplicate_rejection(self) -> None:
        """T03 & T04: Register unique user and reject duplicate (case-insensitive) username."""
        u1 = self.user_manager.register_user("demo_user1", "secret12")
        self.assertEqual(u1["username"], "demo_user1")
        with self.assertRaises(DuplicateResourceError):
            self.user_manager.register_user("demo_user1", "other123")
        with self.assertRaises(DuplicateResourceError):
            self.user_manager.register_user("DEMO_USER1", "other123")

    def test_t13_t38_metadata_and_persistence_after_restart(self) -> None:
        """T13 & T38: Store complete file metadata and confirm persistence across DB reopen."""
        u = self.user_manager.register_user("demo_user2", "pass1234")
        root = self.db.get_folder_by_path("/")
        assert root is not None

        pw_rec = hash_password("filepw", iterations=1000)
        self.db.create_file_record(
            file_id="fid-001",
            filename="report.pdf",
            folder_id=int(root["id"]),
            virtual_path="/report.pdf",
            relative_storage_path="report.pdf",
            file_size=2048,
            file_type="pdf",
            source_created_at="2026-01-10T08:00:00Z",
            sha256="a" * 64,
            uploader_id=int(u["user_id"]),
            uploader_username="demo_user2",
            password_rec=pw_rec,
        )

        # Simulate server/database restart
        self.db.close()
        reopened = DatabaseManager(self.db_path)
        try:
            persisted_user = reopened.get_user_by_username("demo_user2")
            self.assertIsNotNone(persisted_user)
            meta = reopened.get_file_by_path("/report.pdf")
            self.assertIsNotNone(meta)
            assert meta is not None
            self.assertEqual(meta["file_size"], 2048)
            self.assertEqual(meta["file_type"], "pdf")
            self.assertEqual(meta["source_created_at"], "2026-01-10T08:00:00Z")
            self.assertEqual(meta["uploader_username"], "demo_user2")
            self.assertEqual(meta["is_protected"], 1)
        finally:
            reopened.close()
            self.db = DatabaseManager(self.db_path)


if __name__ == "__main__":
    unittest.main()
