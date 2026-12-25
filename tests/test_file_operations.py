"""File upload, download, integrity, folder, creation, deletion, and search tests (T08-T23, T45)."""

from __future__ import annotations

import hashlib
import unittest

from client.network_client import ClientRequestError
from tests.helpers import IsolatedTestCluster


class TestFileOperations(unittest.TestCase):
    """End-to-end tests for file/folder operations, search filters, and checksums."""

    def setUp(self) -> None:
        self.cluster = IsolatedTestCluster(chunk_size=4096)
        self.cluster.start_server()
        self.client, self.tm = self.cluster.create_connected_user("demo_user1", "pass1234")

    def tearDown(self) -> None:
        self.cluster.cleanup()

    def test_t08_t09_t10_upload_download_checksum(self) -> None:
        """T08, T09, T10: Chunked upload, chunked download, and SHA-256 verification."""
        payload = b"SecureShare chunk test payload " * 1500  # ~46 KB across multiple 4 KB chunks
        src = self.cluster.temp_dir / "lecture_notes.txt"
        src.write_bytes(payload)

        meta = self.tm.upload_file(src, "/")
        self.assertEqual(meta["file_size"], len(payload))
        self.assertEqual(meta["file_type"], "txt")
        self.assertEqual(meta["uploader_username"], "demo_user1")
        self.assertEqual(meta["sha256"], hashlib.sha256(payload).hexdigest())

        dest = self.cluster.temp_dir / "downloaded_notes.txt"
        dl_meta = self.tm.download_file("/lecture_notes.txt", dest)
        self.assertEqual(dl_meta["sha256"], meta["sha256"])
        self.assertEqual(dest.read_bytes(), payload)

        # Silent overwrite prevention
        with self.assertRaises(FileExistsError):
            self.tm.download_file("/lecture_notes.txt", dest, overwrite=False)

        # Server rejects upload when declared SHA-256 checksum does not match transferred bytes
        from common.constants import Command
        init_resp = self.client.send_request(
            Command.UPLOAD,
            payload={
                "action": "INIT",
                "folder_path": "/",
                "filename": "corrupt.bin",
                "file_size": 5,
                "sha256": "0" * 64,
            },
        )
        tid = init_resp["payload"]["transfer_id"]
        self.client.send_chunk(tid, 0, b"hello")
        with self.assertRaises(ClientRequestError) as ctx_sha:
            self.client.send_request(
                Command.UPLOAD,
                payload={"action": "COMPLETE", "transfer_id": tid},
                transfer_id=tid,
            )
        self.assertEqual(ctx_sha.exception.error_code, "CHECKSUM_MISMATCH")

    def test_t11_t12_duplicate_and_cross_folder_filenames(self) -> None:
        """T11 & T12: Reject duplicate names in same folder, allow identical names in different folders."""
        self.client.create_folder("/", "FolderA")
        self.client.create_folder("/", "FolderB")

        self.client.create_file("/FolderA", "notes.txt", content="A")
        with self.assertRaises(ClientRequestError) as ctx:
            self.client.create_file("/FolderA", "notes.txt", content="Duplicate")
        self.assertEqual(ctx.exception.error_code, "ALREADY_EXISTS")

        # Identical filename in different folder succeeds
        b_meta = self.client.create_file("/FolderB", "notes.txt", content="B")
        self.assertEqual(b_meta["virtual_path"], "/FolderB/notes.txt")

    def test_t14_t15_t16_t17_t18_search_filters(self) -> None:
        """T14-T18: Search by filename, file type, uploader, size range, and creation date range."""
        c2, _ = self.cluster.create_connected_user("demo_user2", "pass1234")
        self.client.create_folder("/", "Projects")
        self.client.create_file("/Projects", "network_report.pdf", content="x" * 500)
        c2.create_file("/Projects", "summary.txt", content="y" * 50)

        # T14: Partial case-insensitive filename search
        r_name = self.client.search(filename="REPORT")
        self.assertEqual(len(r_name), 1)
        self.assertEqual(r_name[0]["filename"], "network_report.pdf")

        # T15: File-type search
        r_type = self.client.search(file_type="txt")
        self.assertEqual(len(r_type), 1)
        self.assertEqual(r_type[0]["filename"], "summary.txt")

        # T16: Uploader search
        r_up = self.client.search(uploader="demo_user2")
        self.assertEqual(len(r_up), 1)
        self.assertEqual(r_up[0]["uploader_username"], "demo_user2")

        # T17: Size range search
        r_size = self.client.search(min_size=200, max_size=1000)
        self.assertEqual(len(r_size), 1)
        self.assertEqual(r_size[0]["filename"], "network_report.pdf")

        # T18: Creation date search
        today = r_name[0]["source_created_at"][:10]
        r_date = self.client.search(date_from=today, date_to=today)
        self.assertEqual(len(r_date), 2)

    def test_t19_t20_t21_t22_t23_folders_files_and_deletion(self) -> None:
        """T19-T23: Folder creation, recursive folder creation, file creation, file & recursive deletion."""
        created = self.client.create_folders_recursive("/Documents/University/Networking")
        self.assertEqual(len(created), 3)
        self.client.create_file("/Documents/University/Networking", "notes.txt", content="hello")

        listing = self.client.list_folder("/Documents/University/Networking")
        self.assertEqual(listing["files"][0]["filename"], "notes.txt")

        # Non-empty folder deletion requires recursive=True
        with self.assertRaises(ClientRequestError) as ctx:
            self.client.delete_folder("/Documents", recursive=False)
        self.assertEqual(ctx.exception.error_code, "FOLDER_NOT_EMPTY")

        # Delete file first in a test folder, then test recursive folder delete
        self.client.create_file("/", "temp.txt", content="bye")
        self.client.delete_file("/temp.txt")
        self.assertEqual(self.client.search(filename="temp.txt"), [])

        del_res = self.client.delete_folder("/Documents", recursive=True)
        self.assertEqual(del_res["deleted_folder_count"], 3)
        self.assertEqual(del_res["deleted_file_count"], 1)

    def test_t45_empty_file_transfer(self) -> None:
        """T45: Upload and download a 0-byte empty file cleanly with valid SHA-256."""
        empty_src = self.cluster.temp_dir / "empty.bin"
        empty_src.write_bytes(b"")
        meta = self.tm.upload_file(empty_src, "/")
        self.assertEqual(meta["file_size"], 0)

        empty_dest = self.cluster.temp_dir / "empty_out.bin"
        self.tm.download_file("/empty.bin", empty_dest)
        self.assertEqual(empty_dest.read_bytes(), b"")


if __name__ == "__main__":
    unittest.main()
