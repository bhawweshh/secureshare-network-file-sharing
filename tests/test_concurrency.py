"""Multi-client concurrency and race-condition tests (T07, T39, T42)."""

from __future__ import annotations

import threading
import unittest

from client.network_client import ClientRequestError
from tests.helpers import IsolatedTestCluster


class TestConcurrency(unittest.TestCase):
    """Tests for three simultaneous users, concurrent uploads, and duplicate-name races."""

    def setUp(self) -> None:
        self.cluster = IsolatedTestCluster(chunk_size=4096)
        self.cluster.start_server()

    def tearDown(self) -> None:
        self.cluster.cleanup()

    def test_t07_t39_three_simultaneous_clients_and_concurrent_uploads(self) -> None:
        """T07 & T39: Three independent authenticated clients upload concurrently without corruption."""
        clients = [
            self.cluster.create_connected_user("demo_user1", "pass1234"),
            self.cluster.create_connected_user("demo_user2", "pass1234"),
            self.cluster.create_connected_user("demo_user3", "pass1234"),
        ]
        assert self.cluster.server is not None
        self.assertEqual(self.cluster.server.active_client_count(), 3)

        barrier = threading.Barrier(3)
        errors: list[Exception] = []
        uploaded_names: list[str] = []
        lock = threading.Lock()

        def _worker(idx: int) -> None:
            _client, tm = clients[idx]
            src = self.cluster.temp_dir / f"concurrent_{idx}.dat"
            content = (f"user-{idx}-payload-".encode() * 2000)
            src.write_bytes(content)
            try:
                barrier.wait(timeout=5.0)
                meta = tm.upload_file(src, "/")
                with lock:
                    uploaded_names.append(meta["filename"])
            except Exception as exc:
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)

        self.assertEqual(errors, [])
        self.assertEqual(sorted(uploaded_names), ["concurrent_0.dat", "concurrent_1.dat", "concurrent_2.dat"])

        listing = clients[0][0].list_folder("/")
        self.assertEqual(len(listing["files"]), 3)

    def test_t42_concurrent_duplicate_resource_creation(self) -> None:
        """T42: Racing threads creating the same folder/file produce exactly one winner."""
        clients = [
            self.cluster.create_connected_user("demo_user1", "pass1234"),
            self.cluster.create_connected_user("demo_user2", "pass1234"),
            self.cluster.create_connected_user("demo_user3", "pass1234"),
        ]
        barrier = threading.Barrier(3)
        successes = 0
        conflicts = 0
        lock = threading.Lock()

        def _race(idx: int) -> None:
            nonlocal successes, conflicts
            client, _ = clients[idx]
            barrier.wait(timeout=5.0)
            try:
                client.create_folder("/", "SharedRaceFolder")
                with lock:
                    successes += 1
            except ClientRequestError as exc:
                if exc.error_code == "ALREADY_EXISTS":
                    with lock:
                        conflicts += 1
                else:
                    raise

        threads = [threading.Thread(target=_race, args=(i,)) for i in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        self.assertEqual(successes, 1)
        self.assertEqual(conflicts, 2)


if __name__ == "__main__":
    unittest.main()
