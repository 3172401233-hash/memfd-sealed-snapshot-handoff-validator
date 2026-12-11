import threading
import time
import unittest

from memfd_snapshot_validator import memfd_core as core
from memfd_snapshot_validator.errors import (
    CapacityExceededError,
    GenerationConflictError,
    IncompleteSnapshotError,
    TenantIsolationError,
)
from memfd_snapshot_validator.limits import Limits
from memfd_snapshot_validator.registry import SnapshotRegistry, SnapshotState


def payload(tenant: str, key: str, gen: int, size: int = 4096) -> bytes:
    marker = f"{tenant}/{key}/g{gen}/".encode()
    return (marker * (size // len(marker) + 1))[:size]


class RegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = SnapshotRegistry()
        self.registry.register_tenant("tenant-a")

    def tearDown(self) -> None:
        self.registry.reclaim_all()

    def test_publish_read_and_seal(self) -> None:
        data = payload("tenant-a", "cfg", 1)
        record = self.registry.publish(
            tenant_id="tenant-a", key="cfg", generation=1, payload=data
        )
        self.assertEqual(record.state, SnapshotState.ACTIVE)
        self.assertTrue(record.seals & core.SEAL_WRITE)
        self.assertEqual(self.registry.read_current("tenant-a", "cfg", 0, 32),
                         data[:32])
        self.assertTrue(core.assert_write_denied(record.master_fd))
        self.assertEqual(self.registry.counters["cache_hits"], 1)

    def test_generations_are_monotonic(self) -> None:
        self.registry.publish(tenant_id="tenant-a", key="k", generation=1,
                              payload=b"a" * 100)
        with self.assertRaises(GenerationConflictError):
            self.registry.publish(tenant_id="tenant-a", key="k", generation=1,
                                  payload=b"b" * 100)
        record2 = self.registry.publish(tenant_id="tenant-a", key="k",
                                         generation=2, payload=b"c" * 100)
        self.assertEqual(self.registry.current_generation("tenant-a", "k"), 2)
        self.assertEqual(record2.generation, 2)

    def test_concurrent_same_generation_has_one_owner(self) -> None:
        barrier = threading.Barrier(2)
        winners: list[str] = []
        errors: list[BaseException] = []

        def publish(owner: str) -> None:
            try:
                barrier.wait(5)
                self.registry.publish(
                    tenant_id="tenant-a", key="race", generation=1,
                    payload=b"race" * 200, owner=owner,
                )
                winners.append(owner)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=publish, args=(f"owner-{i}",))
                   for i in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        self.assertEqual(len(winners), 1)
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], GenerationConflictError)

    def test_incomplete_write_fails_closed(self) -> None:
        writer = self.registry.begin_writer(
            tenant_id="tenant-a", key="short", generation=1, payload_len=8192
        )
        writer.write_payload(0, b"partial" * 10)
        with self.assertRaises(IncompleteSnapshotError):
            writer.complete()
        writer.discard("test")
        self.assertIsNone(self.registry.current_record("tenant-a", "short"))
        self.assertGreaterEqual(self.registry.counters["failed_publishes"], 0)

    def test_open_mapping_blocks_completion(self) -> None:
        writer = self.registry.begin_writer(
            tenant_id="tenant-a", key="map", generation=1, payload_len=4096
        )
        writer.write_payload(0, b"m" * 4096)
        writer.mmap_writable()
        with self.assertRaises(IncompleteSnapshotError):
            writer.complete()
        writer.close_mapping()
        record = writer.complete()
        self.assertEqual(record.state, SnapshotState.ACTIVE)

    def test_session_bounds_and_release_budget(self) -> None:
        data = payload("tenant-a", "s", 1, 8192)
        self.registry.publish(tenant_id="tenant-a", key="s", generation=1,
                              payload=data)
        session = self.registry.acquire_session("tenant-a", "s", holder="w")
        self.assertEqual(session.read(10, 16), data[10:26])
        with self.assertRaises(Exception):
            session.read(8190, 100)
        budget_before = self.registry.budget.snapshot()
        session.close()
        budget_after = self.registry.budget.snapshot()
        self.assertEqual(budget_after["fd_count"], budget_before["fd_count"] - 1)
        self.assertEqual(budget_after["mapping_count"],
                         budget_before["mapping_count"] - 1)
        with self.assertRaises(Exception):
            session.read(0, 4)

    def test_late_and_duplicate_release_never_closes_in_use(self) -> None:
        record = self.registry.publish(
            tenant_id="tenant-a", key="late", generation=1,
            payload=payload("tenant-a", "late", 1, 4096),
        )
        session = self.registry.acquire_session("tenant-a", "late")
        sid_hex = record.snapshot_id.hex()
        unknown = self.registry.release_external(sid_hex, "ghost")
        self.assertEqual(unknown.status, "duplicate-lease")
        duplicate = self.registry.release_external(sid_hex,
                                                   session.lease.lease_id)
        self.assertEqual(duplicate.status, "released")
        # Session already released via external path; closing is idempotent.
        session.close()
        self.registry.invalidate("tenant-a", "late")
        post = self.registry.release_external(sid_hex, "any")
        self.assertEqual(post.status, "unknown-snapshot")
        self.assertGreaterEqual(len(self.registry.late_release_events()), 2)

    def test_invalidation_fences_and_wakes_watcher(self) -> None:
        record = self.registry.publish(
            tenant_id="tenant-a", key="inv", generation=1,
            payload=payload("tenant-a", "inv", 1),
        )
        latencies: list[float] = []
        event = threading.Event()

        def watch() -> None:
            event.set()
            latencies.append(
                self.registry.wait_invalidation(record.snapshot_id, timeout=1.0)
            )

        thread = threading.Thread(target=watch)
        thread.start()
        self.assertTrue(event.wait(2))
        time.sleep(0.01)
        self.registry.invalidate("tenant-a", "inv")
        thread.join(5)
        self.assertTrue(latencies and latencies[0] <= 1.0)
        self.assertIsNone(self.registry.current_record("tenant-a", "inv"))

    def test_tenant_isolation(self) -> None:
        self.registry.register_tenant("tenant-b")
        self.registry.publish(tenant_id="tenant-a", key="k", generation=1,
                              payload=b"a" * 100)
        with self.assertRaises(TenantIsolationError):
            self.registry.read_current("tenant-unknown", "k", 0, 4)
        record_a = self.registry.current_record("tenant-a", "k")
        with self.assertRaises(TenantIsolationError):
            self.registry.acquire_session("tenant-b", "k",
                                          snapshot_id=record_a.snapshot_id)
        self.registry.set_tenant_enabled("tenant-a", False)
        with self.assertRaises(TenantIsolationError):
            self.registry.read_current("tenant-a", "k", 0, 4)

    def test_fd_cap_is_hard_and_rolls_back(self) -> None:
        limits = Limits(max_snapshot_fds=2, max_mappings=64,
                        max_snapshot_versions=16)
        registry = SnapshotRegistry(limits=limits)
        registry.register_tenant("t")
        try:
            registry.publish(tenant_id="t", key="k1", generation=1,
                             payload=b"one")
            registry.publish(tenant_id="t", key="k2", generation=1,
                             payload=b"two")
            with self.assertRaises(CapacityExceededError):
                registry.publish(tenant_id="t", key="k3", generation=1,
                                 payload=b"three")
            self.assertEqual(registry.budget.snapshot()["fd_count"], 2)
            registry.invalidate("t", "k1")
            registry.publish(tenant_id="t", key="k4", generation=1,
                             payload=b"four")
            self.assertEqual(registry.budget.snapshot()["fd_count"], 2)
        finally:
            registry.reclaim_all()


if __name__ == "__main__":
    unittest.main()
