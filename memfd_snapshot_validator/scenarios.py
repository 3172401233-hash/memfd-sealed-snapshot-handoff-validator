"""End-to-end acceptance scenarios for the sealed snapshot handoff system.

Each scenario returns structured :class:`Check` evidence.  Scenarios combine
the real registry (real memfd + seals + mmap), real ``SCM_RIGHTS`` handoff
over ``AF_UNIX`` socket pairs, threaded races and the deterministic naive
campaign.  The process-level multi-worker lab lives in :mod:`process_lab`.
"""

from __future__ import annotations

import os
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from . import memfd_core as core
from .envelope import HEADER_SIZE, verify_fd
from .errors import (
    CapacityExceededError,
    GenerationConflictError,
    IncompleteSnapshotError,
    ProtocolError,
    TenantIsolationError,
    TenantMismatchError,
)
from .handoff import receive_handoff, send_handoff, validate_received
from .hashing import content_digest, new_hmac_key
from .limits import Limits
from .registry import SnapshotRegistry, SnapshotState
from .simulation import run_campaign


@dataclass
class Check:
    group: str
    name: str
    passed: bool
    detail: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "group": self.group,
            "name": self.name,
            "passed": self.passed,
            "detail": self.detail,
            "evidence": self.evidence,
        }


@dataclass
class ScenarioResult:
    name: str
    title: str
    passed: bool
    checks: list[Check]
    metrics: dict[str, Any] = field(default_factory=dict)
    elapsed_s: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "title": self.title,
            "passed": self.passed,
            "elapsed_s": round(self.elapsed_s, 4),
            "metrics": self.metrics,
            "checks": [c.as_dict() for c in self.checks],
        }


def _check(checks: list[Check], group: str, name: str, passed: bool,
           detail: str = "", **evidence: Any) -> None:
    checks.append(Check(group, name, bool(passed), detail, evidence))


def _payload(tenant: str, key: str, generation: int, size: int = 65536) -> bytes:
    marker = f"{tenant}/{key}/g{generation}/".encode("utf-8")
    return (marker * (size // len(marker) + 1))[:size]


# ---------------------------------------------------------------- scenario 1
def scenario_atomic_generation(quick: bool = False) -> ScenarioResult:
    checks: list[Check] = []
    started = time.perf_counter()
    reg = SnapshotRegistry()
    tenants = ["tenant-a", "tenant-b", "tenant-c", "tenant-d"]
    keys = ["cfg", "session-1", "feed"] if not quick else ["cfg", "session-1"]
    generations = 3 if quick else 5
    try:
        for tenant in tenants:
            reg.register_tenant(tenant)
        for tenant in tenants:
            for key in keys:
                for gen in range(1, generations + 1):
                    payload = _payload(tenant, key, gen, 4096)
                    record = reg.publish(
                        tenant_id=tenant, key=key, generation=gen,
                        payload=payload, owner=f"producer-{tenant}",
                    )
                    _check(
                        checks, "atomic-generation",
                        f"publish {tenant}/{key} g{gen} is complete+sealed",
                        record.state == SnapshotState.ACTIVE
                        and record.seals & core.SEAL_WRITE
                        and record.envelope.payload_digest == content_digest(payload),
                        f"sid={record.snapshot_id.hex()[:12]} seals={record.seals:#x}",
                        snapshot_id=record.snapshot_id.hex(),
                    )
                current = reg.current_record(tenant, key)
                expected = _payload(tenant, key, generations, 4096)
                got = reg.read_current(tenant, key, 0, len(expected))
                _check(
                    checks, "atomic-generation",
                    f"current read {tenant}/{key} equals full gen{generations}",
                    got == expected,
                    f"bytes={len(got)}",
                )

        # Same generation published concurrently by two owners: exactly one wins.
        reg.register_tenant("race-tenant")
        errors: list[Exception] = []
        winners: list[str] = []
        barrier = threading.Barrier(2)

        def publish_one(owner: str) -> None:
            try:
                barrier.wait(2)
                record = reg.publish(
                    tenant_id="race-tenant", key="same-gen", generation=1,
                    payload=b"race-content" * 100, owner=owner,
                )
                winners.append(owner)
            except Exception as exc:  # noqa: BLE001 - scenario records all
                errors.append(exc)

        threads = [
            threading.Thread(target=publish_one, args=("owner-1",)),
            threading.Thread(target=publish_one, args=("owner-2",)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
        conflict = any(isinstance(exc, GenerationConflictError) for exc in errors)
        _check(
            checks, "atomic-generation",
            "concurrent same-generation publish has one owner and one conflict",
            len(winners) == 1 and conflict and len(errors) == 1,
            f"winners={winners} errors={[type(e).__name__ for e in errors]}",
        )
        current = reg.current_record("race-tenant", "same-gen")
        _check(
            checks, "atomic-generation", "exactly one active generation record",
            current is not None and current.generation == 1
            and len([r for r in reg._records.values()
                    if r.tenant_id == "race-tenant" and r.key == "same-gen"]) == 1,
            f"sid={current.snapshot_id.hex()[:12] if current else None}",
        )

        # Incomplete writes must fail explicitly and never enter the cache.
        reg.register_tenant("incomplete-tenant")
        writer = reg.begin_writer(
            tenant_id="incomplete-tenant", key="short", generation=1,
            owner="careless", payload_len=8192,
        )
        writer.write_payload(0, b"only-partial" * 10)
        incomplete_error: Exception | None = None
        try:
            writer.complete()
        except IncompleteSnapshotError as exc:
            incomplete_error = exc
        finally:
            writer.discard("test-cleanup")
        _check(
            checks, "atomic-generation",
            "short producer write is explicitly rejected",
            isinstance(incomplete_error, IncompleteSnapshotError),
            str(incomplete_error),
        )
        _check(
            checks, "atomic-generation",
            "rejected snapshot has no current cache entry",
            reg.current_record("incomplete-tenant", "short") is None,
            f"failed_publishes={reg.counters['failed_publishes']}",
        )
        return ScenarioResult(
            "atomic-generation",
            "One complete generation per snapshot with one owner",
            all(c.passed for c in checks),
            checks,
            metrics={"publish_checks": len(checks)},
            elapsed_s=time.perf_counter() - started,
        )
    finally:
        reg.reclaim_all()


# ---------------------------------------------------------------- scenario 2
def scenario_seal_kernel_enforcement() -> ScenarioResult:
    checks: list[Check] = []
    started = time.perf_counter()
    reg = SnapshotRegistry()
    reg.register_tenant("kernel-tenant")
    try:
        payload = bytes((i * 7) & 0xFF for i in range(16384))
        record = reg.publish(
            tenant_id="kernel-tenant", key="sealed", generation=1, payload=payload
        )
        # 1) Every write through the master FD is denied by the kernel.
        write_denied = core.assert_write_denied(record.master_fd)
        _check(checks, "kernel-seal", "pwrite after F_SEAL_WRITE returns EPERM",
               write_denied, f"seals={record.seals:#x}")
        dup = os.dup(record.master_fd)
        dup_denied = core.assert_write_denied(dup)
        core.close_fd(dup)
        _check(checks, "kernel-seal", "duplicated descriptor inherits write seal",
               dup_denied)
        _check(checks, "kernel-seal", "seal mask contains WRITE and SEAL",
               bool(record.seals & core.SEAL_WRITE and record.seals & core.SEAL_SEAL),
               f"seals={record.seals:#x}")
        _check(checks, "kernel-seal", "sealed image content reads back correctly",
               reg.read_current("kernel-tenant", "sealed", 0, len(payload)) == payload)

        # 2) A memfd with a live shared mapping cannot be write-sealed.
        fd = core.create_memfd("seal-busy", size=4096)
        core.write_all(fd, b"m" * 4096)
        mapping = core.map_readonly(fd, 4096)  # even RO shared mapping blocks
        busy_error: Exception | None = None
        try:
            core.seal_snapshot(fd)
        except core.SealBusyError as exc:
            busy_error = exc
        mapping.close()
        core.close_fd(fd)
        _check(checks, "kernel-seal",
               "seal with a shared mapping fails EBUSY (kernel barrier)",
               isinstance(busy_error, core.SealBusyError),
               str(busy_error) if busy_error else "unexpected success")

        # 3) The registry completion path refuses an open writable mapping and
        # succeeds only after the writer tears it down.
        writer = reg.begin_writer(
            tenant_id="kernel-tenant", key="mapping-barrier", generation=1,
            payload_len=4096,
        )
        writer.write_payload(0, b"q" * 4096)
        writable = writer.mmap_writable()
        blocked: Exception | None = None
        try:
            writer.complete()
        except IncompleteSnapshotError as exc:
            blocked = exc
        _check(checks, "kernel-seal",
               "complete() rejects while writable mapping is open",
               isinstance(blocked, IncompleteSnapshotError), str(blocked))
        writer.close_mapping()
        record2 = writer.complete()
        _check(checks, "kernel-seal",
               "complete() seals and publishes after mapping teardown",
               record2.state == SnapshotState.ACTIVE
               and bool(record2.seals & core.SEAL_WRITE),
               f"seals={record2.seals:#x}")
        return ScenarioResult(
            "kernel-seal", "Kernel enforces immutable sealed generations",
            all(c.passed for c in checks), checks,
            elapsed_s=time.perf_counter() - started,
        )
    finally:
        reg.reclaim_all()


# ---------------------------------------------------------------- scenario 3
def scenario_partial_seal_race() -> ScenarioResult:
    """Real threaded reproduction of seal-while-writing vs safe barrier."""
    checks: list[Check] = []
    started = time.perf_counter()
    page = 4096
    page_count = 8
    size = page * page_count

    # ---- Naive negative control: early seal while writer is mid-flight ----
    fd = core.create_memfd("naive-partial-race", size=size)
    first_half_done = threading.Event()
    allow_second_half = threading.Event()
    writer_error: list[BaseException] = []

    def naive_writer() -> None:
        try:
            for index in range(4):
                core.write_all(fd, b"A" * page, index * page)
            first_half_done.set()
            if not allow_second_half.wait(3.0):
                return
            for index in range(4, page_count):
                core.write_all(fd, b"B" * page, index * page)
        except BaseException as exc:  # noqa: BLE001
            writer_error.append(exc)

    thread = threading.Thread(target=naive_writer, name="naive-producer")
    thread.start()
    assert first_half_done.wait(3.0)
    # Another worker seals immediately: no completion barrier, no digest.
    naive_seals = core.seal_snapshot(fd)
    allow_second_half.set()
    thread.join(5.0)
    mapping = core.map_readonly(fd, size)
    image = bytes(mapping)
    mapping.close()
    core.close_fd(fd)
    zero_pages = [
        index for index in range(page_count)
        if image[index * page : (index + 1) * page] == b"\x00" * page
    ]
    a_pages = [
        index for index in range(4)
        if image[index * page : (index + 1) * page] == b"A" * page
    ]
    writer_seal_error = writer_error[0] if writer_error else None
    naive_reproduced = (
        zero_pages == [4, 5, 6, 7]
        and a_pages == [0, 1, 2, 3]
        and isinstance(writer_seal_error, OSError)
        and getattr(writer_seal_error, "errno", None) == 1
    )
    _check(
        checks, "partial-race",
        "naive early seal produces mixed A/zero pages and blocks late writes",
        naive_reproduced,
        f"zero_pages={zero_pages} a_pages={a_pages} "
        f"late_writer_error={type(writer_seal_error).__name__}:{getattr(writer_seal_error, 'errno', None)} "
        f"seals={naive_seals:#x}",
        zero_pages=zero_pages,
    )

    # ---- Safe system: generation fence + explicit incomplete failure -----
    reg = SnapshotRegistry()
    reg.register_tenant("safe-race")
    try:
        # Concurrent same-generation owners are fenced by the in-progress lock.
        writer1 = reg.begin_writer(
            tenant_id="safe-race", key="race", generation=1,
            owner="owner-1", payload_len=size,
        )
        conflict: Exception | None = None
        try:
            reg.begin_writer(
                tenant_id="safe-race", key="race", generation=1,
                owner="owner-2", payload_len=size,
            )
        except GenerationConflictError as exc:
            conflict = exc
        _check(checks, "partial-race",
               "second owner cannot start the same in-progress generation",
               isinstance(conflict, GenerationConflictError), str(conflict))

        # Producer writes the full payload page by page.
        for index in range(page_count):
            writer1.write_payload(index * page, b"P" * page)
        record = writer1.complete()
        full = reg.read_current("safe-race", "race", 0, size)
        _check(checks, "partial-race",
               "safe completion publishes exactly the complete page image",
               record.state == SnapshotState.ACTIVE and full == b"P" * size,
               f"bytes={len(full)} seals={record.seals:#x}")

        # A genuinely short producer run fails closed with no cache entry.
        writer2 = reg.begin_writer(
            tenant_id="safe-race", key="short-race", generation=1,
            owner="slow-producer", payload_len=size,
        )
        writer2.write_payload(0, b"X" * page)
        short_error: Exception | None = None
        try:
            writer2.complete()
        except IncompleteSnapshotError as exc:
            short_error = exc
        writer2.discard("scenario-cleanup")
        _check(checks, "partial-race",
               "short producer run fails explicitly and stays out of cache",
               isinstance(short_error, IncompleteSnapshotError)
               and reg.current_record("safe-race", "short-race") is None,
               str(short_error))
        return ScenarioResult(
            "partial-seal-race",
            "Seal barriers eliminate torn snapshots",
            all(c.passed for c in checks), checks,
            metrics={"page_size": page, "pages": page_count,
                     "naive_zero_pages": zero_pages},
            elapsed_s=time.perf_counter() - started,
        )
    finally:
        reg.reclaim_all()


# ---------------------------------------------------------------- scenario 4
def scenario_handoff_fd_reuse() -> ScenarioResult:
    checks: list[Check] = []
    started = time.perf_counter()
    key = new_hmac_key()
    reg = SnapshotRegistry(hmac_key=key, limits=Limits(max_snapshot_fds=64,
                                                       max_mappings=64))
    try:
        reg.register_tenant("tenant-a")
        reg.register_tenant("tenant-b")
        payload_a = _payload("tenant-a", "session", 1, 96 * 1024)
        payload_b = _payload("tenant-b", "session", 1, 96 * 1024)
        rec_a = reg.publish(tenant_id="tenant-a", key="session", generation=1,
                            payload=payload_a, owner="producer-a")
        rec_b = reg.publish(tenant_id="tenant-b", key="session", generation=1,
                            payload=payload_b, owner="producer-b")

        sock_a, sock_b = socket.socketpair(type=socket.SOCK_SEQPACKET)
        try:
            send_handoff(sock_a, rec_a.master_fd, key,
                         tenant_id="tenant-a", key="session", generation=1,
                         snapshot_id=rec_a.snapshot_id)
            received_a = receive_handoff(sock_b, key, expected_tenant="tenant-a",
                                         expected_key="session",
                                         expected_generation=1)
            number_a = received_a.fd
            content_a = received_a.payload()
            _check(checks, "handoff-reuse",
                   "SCM_RIGHTS A handoff verifies and reads correct tenant",
                   content_a == payload_a and received_a.envelope.tenant_id == "tenant-a",
                   f"local_fd={number_a} bytes={len(content_a)}")
            received_a.close()  # consumer worker closes its reference

            send_handoff(sock_a, rec_b.master_fd, key,
                         tenant_id="tenant-b", key="session", generation=1,
                         snapshot_id=rec_b.snapshot_id)
            received_b = receive_handoff(sock_b, key, expected_tenant="tenant-b")
            number_b = received_b.fd
            reused = number_a == number_b
            _check(checks, "handoff-reuse",
                   "kernel reuses the closed FD number for tenant B",
                   reused, f"number_a={number_a} number_b={number_b}")

            # The stale number now names tenant B's descriptor.  Reading the
            # on-image envelope reveals the true owner instead of trusting it.
            alias_envelope = verify_fd(number_a, key)
            _check(checks, "handoff-reuse",
                   "envelope on reused number exposes tenant-b identity",
                   alias_envelope.tenant_id == "tenant-b"
                   and alias_envelope.snapshot_id == rec_b.snapshot_id,
                   f"number={number_a} envelope_tenant={alias_envelope.tenant_id}")

            # Safe validation of the stale A ticket against the reused number
            # must fail closed (and closes the bogus alias descriptor).
            stale_rejected = False
            stale_detail = ""
            try:
                validate_received(number_a, received_a.ticket, key,
                                   expected_tenant="tenant-a")
            except Exception as exc:  # noqa: BLE001 - any fail-closed rejection counts
                stale_rejected = True
                stale_detail = f"{type(exc).__name__}: {exc}"
            _check(checks, "handoff-reuse",
                   "stale tenant-A ticket on reused number is rejected",
                   stale_rejected, stale_detail)
            # received_b's fd may have been closed by the fail-closed check;
            # drop the wrapper without a second close error.
            received_b.fd = -1

            # The capability-keyed registry still returns the correct A image.
            session_a = reg.acquire_session("tenant-a", "session", holder="recovered-a")
            fresh_a = session_a.read_all()
            _check(checks, "handoff-reuse",
                   "capability/registry recovery returns tenant-A content",
                   fresh_a == payload_a and session_a.generation == 1,
                   f"bytes={len(fresh_a)}")
            session_a.close()

            # A genuinely mismatched expected tenant on a fresh B handoff is rejected.
            sock_c, sock_d = socket.socketpair(type=socket.SOCK_SEQPACKET)
            try:
                send_handoff(sock_c, rec_b.master_fd, key,
                             tenant_id="tenant-b", key="session", generation=1,
                             snapshot_id=rec_b.snapshot_id)
                mismatch_rejected = False
                try:
                    receive_handoff(sock_d, key, expected_tenant="tenant-a")
                except TenantMismatchError as exc:
                    mismatch_rejected = True
                    mismatch_detail = str(exc)
                _check(checks, "handoff-reuse",
                       "handoff with wrong expected tenant fails TenantMismatch",
                       mismatch_rejected, mismatch_detail)
            finally:
                sock_c.close()
                sock_d.close()
        finally:
            sock_a.close()
            sock_b.close()
        return ScenarioResult(
            "handoff-fd-reuse",
            "FD number reuse cannot cross tenants",
            all(c.passed for c in checks), checks,
            metrics={"fd_number_a": number_a, "fd_number_b": number_b,
                     "reused": number_a == number_b},
            elapsed_s=time.perf_counter() - started,
        )
    finally:
        reg.reclaim_all()


# ---------------------------------------------------------------- scenario 5
def scenario_late_release_refcount() -> ScenarioResult:
    checks: list[Check] = []
    started = time.perf_counter()
    reg = SnapshotRegistry()
    reg.register_tenant("late-tenant")
    try:
        payload = _payload("late-tenant", "cache", 1, 64 * 1024)
        record = reg.publish(tenant_id="late-tenant", key="cache", generation=1,
                             payload=payload)
        session1 = reg.acquire_session("late-tenant", "cache", holder="reader-1")
        session2 = reg.acquire_session("late-tenant", "cache", holder="reader-2")
        sid_hex = record.snapshot_id.hex()
        lease1 = session1.lease.lease_id
        lease2 = session2.lease.lease_id

        # A late release for an unknown lease must not close anything.
        outcome = reg.release_external(sid_hex, "ghost-lease", source="late")
        master_alive = _fd_open(record.master_fd)
        _check(checks, "late-release",
               "late release for unknown lease is ignored",
               outcome.status == "duplicate-lease" and master_alive,
               outcome.detail, status=outcome.status)

        # Normal release of reader-1; the snapshot stays for reader-2.
        session1.close()
        _check(checks, "late-release",
               "one lease release keeps snapshot and other reader alive",
               record.lease_count == 1 and _fd_open(record.master_fd)
               and session2.read(0, 64) == payload[:64],
               f"leases={record.lease_count}")

        # Duplicate/late release of the already-released lease id is idempotent.
        outcome_dup = reg.release_external(sid_hex, lease1, source="retry")
        _check(checks, "late-release",
               "duplicate release of spent lease is idempotent",
               outcome_dup.status == "duplicate-lease"
               and session2.read(0, 64) == payload[:64],
               outcome_dup.detail)

        # Invalidate while reader-2 still holds the snapshot: pending record
        # is bounded and the old image remains readable.
        invalidated = reg.invalidate("late-tenant", "cache")
        _check(checks, "late-release",
               "invalidation with active lease creates pending wait record",
               len(invalidated) == 1 and reg.pending_release_count() == 1
               and record.state == SnapshotState.INVALIDATED,
               f"pending={reg.pending_release_count()}")
        late_old = reg.release_external(sid_hex, lease1, source="very-late")
        _check(checks, "late-release",
               "very late release after invalidation never closes in-use image",
               late_old.status == "duplicate-lease"
               and _fd_open(record.master_fd)
               and session2.read_all() == payload,
               late_old.detail)

        # Last lease release drains and reclaims exactly this snapshot.
        session2.close()
        reclaimed = not _fd_open(record.master_fd) and record.snapshot_id not in reg._records
        _check(checks, "late-release",
               "last lease release reclaims fd/mapping/version exactly once",
               reclaimed and reg.pending_release_count() == 0,
               f"master_fd={record.master_fd}")

        # A release arriving after reclaim is a harmless tombstone event.
        after = reg.release_external(sid_hex, lease2, source="post-reclaim")
        _check(checks, "late-release",
               "post-reclaim late release is recorded and causes no error",
               after.status == "unknown-snapshot"
               and len(reg.late_release_events()) >= 3,
               after.detail)

        # A new generation on the same key is an independent object.
        record2 = reg.publish(tenant_id="late-tenant", key="cache", generation=2,
                              payload=b"new-generation" * 100)
        _check(checks, "late-release",
               "new generation after reclaim has a fresh inode/fd",
               record2.inode != record.inode and _fd_open(record2.master_fd)
               and reg.read_current("late-tenant", "cache", 0, 14) == b"new-generation",
               f"old_inode={record.inode} new_inode={record2.inode}")
        return ScenarioResult(
            "late-release-refcount",
            "Late releases cannot close in-use shared memory",
            all(c.passed for c in checks), checks,
            metrics={"late_events": len(reg.late_release_events())},
            elapsed_s=time.perf_counter() - started,
        )
    finally:
        reg.reclaim_all()


def _fd_open(fd: int) -> bool:
    if fd < 0:
        return False
    try:
        os.fstat(fd)
        return True
    except OSError:
        return False


# ---------------------------------------------------------------- scenario 6
def scenario_invalidation_deadline(quick: bool = False) -> ScenarioResult:
    checks: list[Check] = []
    started = time.perf_counter()
    # The bulk phase intentionally holds hundreds of leased snapshots; hard
    # cap enforcement is exercised separately by scenario_bounded_resources.
    reg = SnapshotRegistry(limits=Limits(
        max_snapshot_versions=2048,
        max_snapshot_fds=2048,
        max_mappings=2048,
        max_pending_release_records=2048,
        max_active_leases=4096,
    ))
    reg.register_tenant("inv-tenant")
    try:
        record = reg.publish(tenant_id="inv-tenant", key="deadline", generation=1,
                             payload=_payload("inv-tenant", "deadline", 1, 8192))
        sid = record.snapshot_id
        latencies: list[float] = []
        waiter_ready = threading.Event()

        def watch() -> None:
            waiter_ready.set()
            latencies.append(reg.wait_invalidation(sid, timeout=1.0))

        watcher = threading.Thread(target=watch, name="invalidator-watcher")
        watcher.start()
        assert waiter_ready.wait(2.0)
        time.sleep(0.01)
        t0 = time.perf_counter()
        reg.invalidate("inv-tenant", "deadline", reason="new-generation")
        call_elapsed = time.perf_counter() - t0
        watcher.join(2.0)
        latency_ms = latencies[0] * 1000 if latencies else -1
        _check(checks, "invalidation-slo",
               "invalidation signal reaches waiter within 1 second",
               bool(latencies) and latencies[0] <= reg.limits.invalidation_deadline_s,
               f"watcher_latency_ms={latency_ms:.3f} call_ms={call_elapsed*1000:.3f}",
               latency_ms=round(latency_ms, 3))
        _check(checks, "invalidation-slo",
               "new reads immediately miss the invalidated generation",
               reg.current_record("inv-tenant", "deadline") is None)

        record2 = reg.publish(tenant_id="inv-tenant", key="deadline", generation=2,
                              payload=_payload("inv-tenant", "deadline", 2, 8192))
        got = reg.read_current("inv-tenant", "deadline", 0, 32)
        _check(checks, "invalidation-slo",
               "cache resolves the new generation after invalidation",
               record2.generation == 2 and got.startswith(b"inv-tenant/deadline/g2/"),
               got[:32].decode(errors="replace"))

        # Bulk invalidation with pinned leases: measure max convergence.
        count = 50 if quick else 200
        sessions: list[Any] = []
        sids: list[bytes] = []
        for index in range(count):
            key = f"bulk-{index}"
            reg.register_tenant("bulk")
            rec = reg.publish(tenant_id="bulk", key=key, generation=1,
                              payload=f"bulk-{index}".encode() * 64)
            sids.append(rec.snapshot_id)
            sessions.append(reg.acquire_session("bulk", key, holder=f"w-{index}"))
        t0 = time.perf_counter()
        reg.invalidate("bulk")
        bulk_elapsed = time.perf_counter() - t0
        max_wait = 0.0
        for sid in sids:
            max_wait = max(max_wait, reg.wait_invalidation(sid, timeout=1.0))
        _check(checks, "invalidation-slo",
               f"bulk invalidation of {count} snapshots converges within 1s",
               bulk_elapsed <= 1.0 and max_wait <= 1.0
               and reg.pending_release_count() == count,
               f"call_ms={bulk_elapsed*1000:.2f} max_wait_ms={max_wait*1000:.2f} "
               f"pending={reg.pending_release_count()}",
               bulk_call_ms=round(bulk_elapsed * 1000, 3),
               max_wait_ms=round(max_wait * 1000, 3))
        for session in sessions:
            session.close()
        _check(checks, "invalidation-slo",
               "all pending release records drain after leases release",
               reg.pending_release_count() == 0,
               f"pending={reg.pending_release_count()}")
        return ScenarioResult(
            "invalidation-deadline", "Snapshot invalidation completes under 1s",
            all(c.passed for c in checks), checks,
            metrics={"single_latency_ms": round(latency_ms, 3),
                     "bulk_count": count, "bulk_call_ms": round(bulk_elapsed * 1000, 3)},
            elapsed_s=time.perf_counter() - started,
        )
    finally:
        reg.reclaim_all()


# ---------------------------------------------------------------- scenario 7
def scenario_tenant_isolation_load(quick: bool = False) -> ScenarioResult:
    checks: list[Check] = []
    started = time.perf_counter()
    reg = SnapshotRegistry()
    tenants = ["iso-a", "iso-b", "iso-c", "iso-d"]
    for tenant in tenants:
        reg.register_tenant(tenant)
    rounds = 200 if quick else 2000
    stop = threading.Event()
    errors: list[BaseException] = []
    read_counts = {tenant: 0 for tenant in tenants}
    count_lock = threading.Lock()

    def reader(tenant: str) -> None:
        try:
            session = reg.acquire_session(tenant, "hot", holder=f"reader-{tenant}")
            expected_gen = 1
            while not stop.is_set():
                data = session.read(0, 64)
                if not data.startswith(f"{tenant}/hot/g{session.generation}/".encode()):
                    errors.append(AssertionError(
                        f"{tenant} read wrong content gen={session.generation}: {data[:32]!r}"))
                    return
                with count_lock:
                    read_counts[tenant] += 1
                if read_counts[tenant] % 500 == 0:
                    # Re-resolve current generation periodically.
                    current = reg.current_generation(tenant, "hot")
                    if current is not None and current != session.generation:
                        session.close()
                        session = reg.acquire_session(tenant, "hot",
                                                      holder=f"reader-{tenant}")
                        expected_gen = session.generation
                if read_counts[tenant] >= rounds:
                    break
            session.close()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    for tenant in tenants:
        reg.publish(tenant_id=tenant, key="hot", generation=1,
                    payload=_payload(tenant, "hot", 1, 16384))
    readers = [threading.Thread(target=reader, args=(t,), name=f"reader-{t}")
               for t in tenants]
    for thread in readers:
        thread.start()

    # Rotate generations only for tenant iso-a; bystanders must be unaffected.
    for gen in range(2, 5 if not quick else 3):
        time.sleep(0.02)
        reg.publish(tenant_id="iso-a", key="hot", generation=gen,
                    payload=_payload("iso-a", "hot", gen, 16384))
    for thread in readers:
        thread.join(10.0)
    stop.set()
    total_reads = sum(read_counts.values())
    _check(checks, "tenant-isolation",
           "concurrent readers of 4 tenants always see their own content",
           not errors and total_reads >= rounds * len(tenants),
           f"reads={read_counts} errors={[type(e).__name__ for e in errors][:3]}",
           read_counts=read_counts)

    # Invalidate one tenant; the others keep stable correct hits.
    reg.invalidate("iso-a", "hot")
    for tenant in ["iso-b", "iso-c", "iso-d"]:
        data = reg.read_current(tenant, "hot", 0, 40)
        _check(checks, "tenant-isolation",
               f"unaffected tenant {tenant} keeps correct current content",
               data.startswith(f"{tenant}/hot/g1/".encode()), data[:40].decode())
    try:
        reg.read_current("iso-a", "hot", 0, 16)
        _check(checks, "tenant-isolation", "invalidated tenant-a misses", False)
    except KeyError:
        _check(checks, "tenant-isolation", "invalidated tenant-a misses", True,
               "KeyError as expected")

    # Cross-tenant capability use is rejected.
    rec_b = reg.current_record("iso-b", "hot")
    cross_error: Exception | None = None
    try:
        reg.acquire_session("iso-a", "hot", snapshot_id=rec_b.snapshot_id)
    except Exception as exc:  # noqa: BLE001
        cross_error = exc
    _check(checks, "tenant-isolation",
           "snapshot capability cannot be used under another tenant",
           isinstance(cross_error, TenantIsolationError),
           f"{type(cross_error).__name__ if cross_error else None}: {cross_error}")
    return ScenarioResult(
        "tenant-isolation-load",
        "Multi-tenant traffic stays isolated under rotation/invalidation",
        all(c.passed for c in checks), checks,
        metrics={"total_reads": total_reads, "read_counts": read_counts},
        elapsed_s=time.perf_counter() - started,
    )


def _bounds_registry(**overrides: Any) -> SnapshotRegistry:
    options: dict[str, Any] = dict(
        max_snapshot_bytes=4096,
        max_snapshot_fds=64,
        max_mappings=64,
        max_snapshot_versions=64,
        max_versions_per_key=8,
        max_leases_per_snapshot=64,
        max_pending_release_records=16,
        max_late_release_ring=64,
    )
    options.update(overrides)
    limits = Limits(**options)
    registry = SnapshotRegistry(limits=limits)
    registry.register_tenant("cap")
    return registry


def scenario_bounded_resources() -> ScenarioResult:
    checks: list[Check] = []
    started = time.perf_counter()
    metrics: dict[str, Any] = {}

    def expect_cap(name: str, fn: Callable[[], Any]) -> Exception | None:
        try:
            fn()
        except CapacityExceededError as exc:
            return exc
        return None

    # Phase 1: per-snapshot and total payload byte caps with budget return.
    reg = _bounds_registry(max_total_payload_bytes=4096)
    try:
        over = expect_cap("oversize", lambda: reg.publish(
            tenant_id="cap", key="too-big", generation=1, payload=b"x" * 5000))
        _check(checks, "bounds", "per-snapshot payload cap enforced",
               isinstance(over, CapacityExceededError), str(over))
        reg.publish(tenant_id="cap", key="bytes-1", generation=1, payload=b"a" * 2500)
        bytes_before = reg.budget.snapshot()["payload_bytes"]
        over_bytes = expect_cap("bytes", lambda: reg.publish(
            tenant_id="cap", key="bytes-2", generation=1, payload=b"b" * 2500))
        bytes_after_failed = reg.budget.snapshot()["payload_bytes"]
        _check(checks, "bounds", "total payload byte cap enforced and reservation rolled back",
               isinstance(over_bytes, CapacityExceededError)
               and bytes_before == 2500 and bytes_after_failed == 2500,
               f"before={bytes_before} after_failed={bytes_after_failed} {over_bytes}")
        reg.invalidate("cap", "bytes-1")
        reg.publish(tenant_id="cap", key="bytes-2", generation=1, payload=b"b" * 2500)
        _check(checks, "bounds", "payload byte budget returns after reclaim",
               reg.budget.snapshot()["payload_bytes"] == 2500)
    finally:
        reg.reclaim_all()

    # Phase 2: descriptor (FD) hard cap.
    reg = _bounds_registry(max_snapshot_fds=3)
    try:
        for index in range(3):
            reg.publish(tenant_id="cap", key=f"fd-{index}", generation=1,
                        payload=f"f{index}".encode())
        fd_over = expect_cap("fd", lambda: reg.publish(
            tenant_id="cap", key="fd-overflow", generation=1, payload=b"x"))
        fd_count = reg.budget.snapshot()["fd_count"]
        _check(checks, "bounds", "snapshot descriptor count hard cap enforced",
               isinstance(fd_over, CapacityExceededError) and fd_count == 3,
               f"fd_count={fd_count} cap=3 {fd_over}")
        reg.invalidate("cap", "fd-0")  # zero-lease -> reclaim one master fd
        reg.publish(tenant_id="cap", key="fd-3", generation=1, payload=b"f3")
        _check(checks, "bounds", "descriptor budget returns after reclaim",
               reg.budget.snapshot()["fd_count"] == 3)
        metrics["fd_phase"] = reg.budget.snapshot()
    finally:
        reg.reclaim_all()

    # Phase 3: mapping cap across node mapping and lease mappings.
    reg = _bounds_registry(max_mappings=3)
    sessions: list[Any] = []
    try:
        reg.publish(tenant_id="cap", key="maps", generation=1, payload=b"m" * 128)
        sessions.append(reg.acquire_session("cap", "maps", holder="w1"))
        sessions.append(reg.acquire_session("cap", "maps", holder="w2"))
        map_over = expect_cap("mapping", lambda: reg.acquire_session(
            "cap", "maps", holder="w3"))
        map_count = reg.budget.snapshot()["mapping_count"]
        _check(checks, "bounds", "mmap mapping count hard cap enforced",
               isinstance(map_over, CapacityExceededError) and map_count == 3,
               f"mapping_count={map_count} cap=3 active_leases={reg.metrics()['active_leases']}")
        for session in sessions:
            session.close()
        _check(checks, "bounds", "mapping budget released when leases close",
               reg.budget.snapshot()["mapping_count"] == 1
               and reg.metrics()["active_leases"] == 0)
    finally:
        for session in sessions:
            try:
                session.close()
            except Exception:  # noqa: BLE001
                pass
        reg.reclaim_all()

    # Phase 4: per-snapshot lease cap.
    reg = _bounds_registry(max_leases_per_snapshot=2)
    sessions = []
    try:
        record = reg.publish(tenant_id="cap", key="lease-cap", generation=1,
                             payload=b"lease" * 64)
        sessions.append(reg.acquire_session("cap", "lease-cap", holder="w1"))
        sessions.append(reg.acquire_session("cap", "lease-cap", holder="w2"))
        lease_over = expect_cap("lease", lambda: reg.acquire_session(
            "cap", "lease-cap", holder="w3"))
        _check(checks, "bounds", "per-snapshot lease cap enforced",
               isinstance(lease_over, CapacityExceededError)
               and record.lease_count == 2,
               f"leases={record.lease_count} {lease_over}")
    finally:
        for session in sessions:
            session.close()
        reg.reclaim_all()

    # Phase 5: per-key version cap with pinned history; release frees slot.
    reg = _bounds_registry(max_versions_per_key=2)
    pin_old = pin_new = None
    try:
        reg.publish(tenant_id="cap", key="versions", generation=1, payload=b"v1")
        pin_old = reg.acquire_session("cap", "versions", generation=1, holder="pin1")
        reg.publish(tenant_id="cap", key="versions", generation=2, payload=b"v2")
        pin_new = reg.acquire_session("cap", "versions", holder="pin2")
        version_over = expect_cap("version", lambda: reg.publish(
            tenant_id="cap", key="versions", generation=3, payload=b"v3"))
        _check(checks, "bounds", "per-key version cap blocks third pinned generation",
               isinstance(version_over, CapacityExceededError), str(version_over))
        pin_old.close()  # gen1 drains -> reclaimed -> slot frees
        record3 = reg.publish(tenant_id="cap", key="versions", generation=3,
                              payload=b"v3")
        _check(checks, "bounds", "releasing pinned history allows new generation",
               record3.generation == 3
               and reg.current_generation("cap", "versions") == 3)
    finally:
        if pin_old is not None:
            pin_old.close()
        if pin_new is not None:
            pin_new.close()
        reg.reclaim_all()

    # Phase 6: pending-release record cap.
    reg = _bounds_registry(max_pending_release_records=3)
    pending_sessions: list[Any] = []
    extra_session = None
    try:
        for index in range(3):
            key = f"pending-{index}"
            reg.publish(tenant_id="cap", key=key, generation=1, payload=b"p")
            pending_sessions.append(reg.acquire_session("cap", key, holder="p"))
            reg.invalidate("cap", key)
        reg.publish(tenant_id="cap", key="pending-extra", generation=1, payload=b"e")
        extra_session = reg.acquire_session("cap", "pending-extra", holder="p-extra")
        pending_over = expect_cap("pending", lambda: reg.invalidate(
            "cap", "pending-extra"))
        _check(checks, "bounds", "pending-release record cap enforced before mutation",
               isinstance(pending_over, CapacityExceededError)
               and reg.pending_release_count() == 3
               and reg.current_generation("cap", "pending-extra") == 1,
               f"pending={reg.pending_release_count()} {pending_over}")
        for session in pending_sessions:
            session.close()
        _check(checks, "bounds", "pending records drain when leases release",
               reg.pending_release_count() == 0)
    finally:
        for session in pending_sessions:
            session.close()
        if extra_session is not None:
            extra_session.close()
        reg.reclaim_all()

    # Phase 7: late-release event ring is bounded.
    reg = _bounds_registry(max_late_release_ring=8)
    try:
        for index in range(28):
            reg.release_external("deadbeef" * 8, f"lease-{index}")
        ring_size = len(reg.late_release_events())
        _check(checks, "bounds", "late-release event ring has a real bound",
               ring_size == 8, f"ring={ring_size}")
    finally:
        reg.reclaim_all()

    return ScenarioResult(
        "bounded-resources",
        "Descriptors, mappings, versions and pending records have hard caps",
        all(c.passed for c in checks), checks, metrics=metrics,
        elapsed_s=time.perf_counter() - started,
    )


# ---------------------------------------------------------------- scenario 9
def scenario_race_campaign(quick: bool = False) -> ScenarioResult:
    checks: list[Check] = []
    started = time.perf_counter()
    report = run_campaign(seeds=8 if quick else 32)
    _check(
        checks, "negative-control",
        "naive implementation reproduces all five failure classes",
        report.naive_detected_all_classes and report.naive_violations,
        f"kinds={report.naive_kinds}",
        naive_kinds=report.naive_kinds,
    )
    _check(
        checks, "negative-control",
        "safe model holds all invariants across seeded campaigns",
        not report.safe_violations,
        f"safe_violations={len(report.safe_violations)} "
        f"early_seals_rejected={report.safe_rejected_early_seals}",
        safe_violation_kinds=report.safe_violation_kinds,
    )
    return ScenarioResult(
        "race-campaign", "Deterministic race campaign: naive fails, safe holds",
        all(c.passed for c in checks), checks,
        metrics=report.as_dict(),
        elapsed_s=time.perf_counter() - started,
    )


SCENARIOS: list[Callable[[bool], ScenarioResult]] = [
    scenario_atomic_generation,
    scenario_seal_kernel_enforcement,
    scenario_partial_seal_race,
    scenario_handoff_fd_reuse,
    scenario_late_release_refcount,
    scenario_invalidation_deadline,
    scenario_tenant_isolation_load,
    scenario_bounded_resources,
    scenario_race_campaign,
]


def run_all_scenarios(profile: str = "standard") -> list[ScenarioResult]:
    quick = profile == "quick"
    results: list[ScenarioResult] = []
    for factory in SCENARIOS:
        results.append(factory(quick) if factory.__code__.co_argcount else factory())
    return results
