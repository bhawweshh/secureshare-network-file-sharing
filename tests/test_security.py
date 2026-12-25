"""Security, access control, password protection, traversal, and TLS tests (T24-T29, T34, T41, T44)."""

from __future__ import annotations

import ssl
import unittest
from pathlib import Path

from common.utilities import PathValidationError, safe_resolve_storage_path
from client.network_client import ClientRequestError
from scripts.generate_certificates import generate_self_signed_cert
from tests.helpers import IsolatedTestCluster


class TestSecurity(unittest.TestCase):
    """Tests for passwords, inherited folder protection, traversal prevention, and TLS."""

    def setUp(self) -> None:
        self.cluster = IsolatedTestCluster()
        self.cluster.start_server()

    def tearDown(self) -> None:
        self.cluster.cleanup()

    def test_t24_t25_t26_file_password_protection(self) -> None:
        """T24, T25, T26: Protected file creation, correct password access, and wrong password rejection."""
        c1, tm1 = self.cluster.create_connected_user("demo_user1", "pass1234")
        c2, tm2 = self.cluster.create_connected_user("demo_user2", "pass1234")

        local_src = self.cluster.temp_dir / "secret.txt"
        local_src.write_bytes(b"confidential content")
        tm1.upload_file(local_src, "/", password="fileSecret1")

        dl_path = self.cluster.temp_dir / "out.txt"
        # Wrong password rejected
        with self.assertRaises(ClientRequestError) as ctx:
            tm2.download_file("/secret.txt", dl_path, password="wrong")
        self.assertIn(ctx.exception.error_code, ("WRONG_RESOURCE_PASSWORD", "PASSWORD_REQUIRED"))
        self.assertFalse(dl_path.exists())

        # Correct password succeeds
        meta = tm2.download_file("/secret.txt", dl_path, password="fileSecret1")
        self.assertEqual(meta["filename"], "secret.txt")
        self.assertEqual(dl_path.read_bytes(), b"confidential content")

    def test_t27_t28_t44_folder_protection_inheritance_and_metadata_hiding(self) -> None:
        """T27, T28, T44: Protected folder blocks direct paths, descendants, search, and metadata disclosure."""
        c1, _ = self.cluster.create_connected_user("demo_user1", "pass1234")
        c2, _ = self.cluster.create_connected_user("demo_user2", "pass1234")

        c1.create_folder("/", "Vault", password="vaultPass")
        c1.create_folders_recursive("/Vault/Sub")
        c1.create_file("/Vault/Sub", "hidden_plan.txt", content="top secret")

        # T28: c2 cannot list /Vault or /Vault/Sub or get metadata without unlocking /Vault
        with self.assertRaises(ClientRequestError) as ctx1:
            c2.list_folder("/Vault/Sub")
        self.assertEqual(ctx1.exception.error_code, "PASSWORD_REQUIRED")

        with self.assertRaises(ClientRequestError) as ctx2:
            c2.get_metadata("/Vault/Sub/hidden_plan.txt")
        self.assertEqual(ctx2.exception.error_code, "PASSWORD_REQUIRED")

        # T44: Search must NOT disclose files inside locked protected folders
        search_before = c2.search(filename="hidden_plan")
        self.assertEqual(search_before, [])

        # T44: Notifications for files created inside protected folder must not leak to unauthorized sessions
        c2.notification_handler.drain()
        c1.create_file("/Vault/Sub", "secret_note.txt", content="only for unlocked")
        leaked = [
            n for n in c2.notification_handler.drain()
            if "secret_note.txt" in str(n)
        ]
        self.assertEqual(leaked, [])

        # Unlocking parent folder grants access to descendants and search results
        c2.verify_password("folder", "/Vault", "vaultPass")
        listing = c2.list_folder("/Vault/Sub")
        self.assertEqual(len(listing["files"]), 2)
        search_after = c2.search(filename="hidden_plan")
        self.assertEqual(len(search_after), 1)

        # Owner can change and remove folder password, which invalidates prior unlocks
        c1.set_password("folder", "/Vault", "newVaultPass", old_password="vaultPass")
        with self.assertRaises(ClientRequestError) as ctx_recheck:
            c2.list_folder("/Vault")
        self.assertEqual(ctx_recheck.exception.error_code, "PASSWORD_REQUIRED")
        c1.remove_password("folder", "/Vault", "newVaultPass")
        self.assertEqual(len(c2.list_folder("/Vault/Sub")["files"]), 2)

    def test_t29_unauthorised_deletion_prevention(self) -> None:
        """T29: Non-owner cannot delete files or folders owned by another user."""
        c1, _ = self.cluster.create_connected_user("demo_user1", "pass1234")
        c2, _ = self.cluster.create_connected_user("demo_user2", "pass1234")

        c1.create_folder("/", "User1Dir")
        c1.create_file("/User1Dir", "owned.txt", content="owner only")

        with self.assertRaises(ClientRequestError) as ctx_f:
            c2.delete_file("/User1Dir/owned.txt")
        self.assertEqual(ctx_f.exception.error_code, "ACCESS_DENIED")

        with self.assertRaises(ClientRequestError) as ctx_d:
            c2.delete_folder("/User1Dir", recursive=True)
        self.assertEqual(ctx_d.exception.error_code, "ACCESS_DENIED")

    def test_t34_path_traversal_rejection(self) -> None:
        """T34: Server and utilities reject path traversal attempts and forbidden paths."""
        c1, _ = self.cluster.create_connected_user("demo_user1", "pass1234")
        for bad_path in ("../secret", "/../../etc/passwd", "C:\\Windows\\win.ini", "bad\x00name"):
            with self.assertRaises(ClientRequestError) as ctx:
                c1.list_folder(bad_path)
            self.assertIn(ctx.exception.error_code, ("PATH_TRAVERSAL", "INVALID_PATH"))

        with self.assertRaises(PathValidationError):
            safe_resolve_storage_path(self.cluster.temp_dir / "storage", "/../outside")

    def test_t41_tls_certificate_verification(self) -> None:
        """T41: Trusted certificate succeeds; untrusted certificate is rejected by TLS verification."""
        other_cert = self.cluster.temp_dir / "certs" / "other.crt"
        other_key = self.cluster.temp_dir / "certs" / "other.key"
        generate_self_signed_cert(other_cert, other_key, common_name="127.0.0.1")

        bad_client, _ = self.cluster.create_client(trusted_cert=other_cert)
        with self.assertRaises(ssl.SSLError):
            bad_client.connect()

        good_client, _ = self.cluster.create_client()
        info = good_client.connect()
        self.assertEqual(info["protocol_version"], "1.0")


if __name__ == "__main__":
    unittest.main()
