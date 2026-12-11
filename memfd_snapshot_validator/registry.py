"""Safe multi-tenant snapshot registry and cache read path.

Invariants enforced here (and exercised by the validator scenarios):

* One ``(tenant, key, generation)`` maps to exactly one snapshot with one
  random ``snapshot_id`` capability and one owner.
* A snapshot becomes visible only after the writer barrier, full-payload
  digest verification and a successful ``F_SEAL_WRITE|F_SEAL_SEAL``.
* After sealing the kernel rejects every write; the registry never exposes
  a WRITING/FAILED image through the cache.
* Cache identity is ``(tenant, key, generation, snapshot_id)``; raw FD
  numbers are never keys and never survive process restart.
* Reclamation is reference counted: a snapshot (and its mappings/fd) is
  reclaimed only after every lease is released.  Late/duplicate release
  messages are recorded and never close in-use objects.
* All four growing resources (fds, mappings, versions, pending-release
  records) plus payload bytes have hard caps.
"""

from __future__ import annotations

import mmap
import os
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable

from . import memfd_core as core
from .envelope import (
    HEADER_SIZE,
    Envelope,
    build_header,
    verify_fd,
)
from .errors import (
    CapacityExceededError,
    GenerationConflictError,
    IncompleteSnapshotError,
    LeaseError,
    SnapshotBoundsError,
    StaleGenerationError,
    TenantIsolationError,
)
from .hashing import new_hmac_key, new_lease_id, new_snapshot_id
from .limits import AuditRing, Limits, ResourceBudget


class SnapshotState(str, Enum):
    WRITING = "writing"
    SEALING = "sealing"
    ACTIVE = "active"            # current generation for (tenant, key)
    SUPERSEDED = "superseded"    # newer generation published; old leases drain
    INVALIDATED = "invalidated"  # explicit invalidation; old leases drain
    RECLAIMED = "reclaimed"
    FAILED = "failed"


@dataclass
class Lease:
    lease_id: str
    snapshot_id: bytes
    tenant_id: str
    key: str
    generation: int
    holder: str
    fd: int
    mapping: mmap.mmap | None
    acquired_monotonic: float
    released: bool = False
    release_note: str = ""
    payload_size: int = 0

    def read_payload(self, offset: int, length: int) -> bytes:
        if self.released or self.mapping is None:
            raise LeaseError(f"lease {self.lease_id} is not active")
        end = offset + length
        if offset < 0 or length < 0 or end > self.payload_size:
            raise SnapshotBoundsError(
                f"read [{offset}:{end}) outside payload of {self.payload_size}"
            )
        return self.mapping[offset:end]

    def read_all_payload(self) -> bytes:
        if self.mapping is None:
            raise LeaseError("lease has no mapping")
        return self.mapping[: self.payload_size]

    def close(self) -> None:
        if self.mapping is not None:
            try:
                self.mapping.close()
            except (BufferError, ValueError):
                pass
            self.mapping = None
        core.close_fd(self.fd)


@dataclass
class PendingRelease:
    snapshot_id: bytes
    tenant_id: str
    key: str
    generation: int
    reason: str
    invalidated_monotonic: float
    leases_at_invalidation: int


@dataclass
class SnapshotRecord:
    snapshot_id: bytes
    tenant_id: str
    key: str
    generation: int
    owner: str
    envelope: Envelope
    master_fd: int
    seals: int
    state: SnapshotState
    created_monotonic: float
    sealed_monotonic: float | None = None
    published_monotonic: float | None = None
    invalidated_monotonic: float | None = None
    read_mapping: mmap.mmap | None = None
    inode: tuple[int, int] = (0, 0)
    leases: dict[str, Lease] = field(default_factory=dict)
    failure: str | None = None

    @property
    def lease_count(self) -> int:
        return len(self.leases)


@dataclass
class ReleaseOutcome:
    status: str
    lease_id: str | None
    snapshot_id_hex: str
    detail: str = ""


class WriterSession:
    """Owner-side staged image: writes payload, then completes the seal barrier."""

    def __init__(
        self,
        registry: "SnapshotRegistry",
        *,
        tenant_id: str,
        key: str,
        generation: int,
        owner: str,
        expected_payload_len: int,
        snapshot_id: bytes,
    ) -> None:
        self._registry = registry
        self.tenant_id = tenant_id
        self.key = key
        self.generation = generation
        self.owner = owner
        self.expected_payload_len = expected_payload_len
        self.snapshot_id = snapshot_id
        self.fd = core.create_memfd(
            f"memfd-snap-{tenant_id}-{key}-g{generation}",
            size=HEADER_SIZE + expected_payload_len,
        )
        self._writable_map: mmap.mmap | None = None
        self.bytes_written = 0
        self.closed = False
        self.completed = False

    def write_payload(self, offset: int, data: bytes) -> None:
        if self.completed or self.closed:
            raise SnapshotErrorState("writer already finished")
        if offset < 0 or offset + len(data) > self.expected_payload_len:
            raise SnapshotBoundsError("payload write outside declared length")
        core.write_all(self.fd, data, HEADER_SIZE + offset)
        if offset == 0:
            self.bytes_written = max(self.bytes_written, len(data))
        else:
            self.bytes_written = max(self.bytes_written, offset + len(data))

    def mmap_writable(self) -> mmap.mmap:
        """Map the image writable.  Must be closed before ``complete()``."""
        if self._writable_map is not None:
            return self._writable_map
        self._registry.budget.acquire("mapping")
        try:
            self._writable_map = core.map_writable(
                self.fd, HEADER_SIZE + self.expected_payload_len
            )
        except Exception:
            self._registry.budget.release("mapping")
            raise
        return self._writable_map

    def close_mapping(self) -> None:
        if self._writable_map is not None:
            self._writable_map.close()
            self._writable_map = None
            self._registry.budget.release("mapping")

    def _build_header_and_verify(self) -> Envelope:
        from .hashing import digest_fd_range

        digest = digest_fd_range(self.fd, HEADER_SIZE, self.expected_payload_len)
        # The declared digest is recomputed from bytes actually present, so a
        # short write is detected by the ledger below and by size checks.
        header = build_header(
            tenant_id=self.tenant_id,
            key=self.key,
            generation=self.generation,
            snapshot_id=self.snapshot_id,
            payload_len=self.expected_payload_len,
            payload_digest=digest,
            hmac_key=self._registry.hmac_key,
        )
        core.write_all(self.fd, header, 0)
        envelope = verify_fd(self.fd, self._registry.hmac_key)
        return envelope

    def complete(self) -> SnapshotRecord:
        """Barrier + integrity + seal + publish.  Fails closed on any gap."""
        if self.completed:
            raise GenerationConflictError("writer completed twice")
        if self.closed:
            raise IncompleteSnapshotError("writer was discarded")
        if self._writable_map is not None:
            raise IncompleteSnapshotError(
                "writable mapping still open; close it before sealing"
            )
        if self.bytes_written < self.expected_payload_len:
            raise IncompleteSnapshotError(
                f"incomplete payload: {self.bytes_written}/{self.expected_payload_len} "
                "bytes written; snapshot is explicitly rejected"
            )
        envelope = self._build_header_and_verify()
        seals = core.seal_snapshot(self.fd)
        if not core.assert_write_denied(self.fd):
            raise core.SealError("kernel allowed write after sealing")
        identity = core.memfd_identity(self.fd)
        record = self._registry._register_completed(
            writer=self, envelope=envelope, seals=seals, identity=identity
        )
        self.completed = True
        return record

    def discard(self, reason: str = "discarded") -> None:
        if self.completed:
            return
        self.close_mapping()
        core.close_fd(self.fd)
        self.closed = True
        self._registry.audit.add(
            event="writer-discarded",
            tenant=self.tenant_id,
            key=self.key,
            generation=self.generation,
            reason=reason,
        )


class SnapshotErrorState(IncompleteSnapshotError):
    pass


class ConsumerSession:
    """A worker-side pinned read session for one generation."""

    def __init__(self, registry: "SnapshotRegistry", lease: Lease) -> None:
        self._registry = registry
        self.lease = lease
        self.closed = False

    @property
    def generation(self) -> int:
        return self.lease.generation

    @property
    def snapshot_id_hex(self) -> str:
        return self.lease.snapshot_id.hex()

    def read(self, offset: int, length: int) -> bytes:
        if self.closed:
            raise LeaseError("session closed")
        return self.lease.read_payload(offset, length)

    def read_all(self) -> bytes:
        return self.lease.read_all_payload()

    def is_current(self) -> bool:
        return self._registry.is_current(self.lease.tenant_id, self.lease.key,
                                         self.lease.snapshot_id)

    def current_generation(self) -> int | None:
        return self._registry.current_generation(self.lease.tenant_id, self.lease.key)

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self._registry.release_lease(self.lease)

    def __enter__(self) -> "ConsumerSession":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class SnapshotRegistry:
    """Thread-safe multi-tenant snapshot lifecycle manager."""

    def __init__(
        self,
        limits: Limits | None = None,
        hmac_key: bytes | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.limits = limits or Limits()
        self.budget = ResourceBudget(self.limits)
        self.hmac_key = hmac_key or new_hmac_key()
        self._clock = clock
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self.audit = AuditRing(self.limits.max_audit_events)
        self._tenants: dict[str, dict[str, Any]] = {}
        self._records: dict[bytes, SnapshotRecord] = {}
        self._current: dict[tuple[str, str], bytes] = {}
        self._versions: dict[tuple[str, str], deque[bytes]] = {}
        self._pending: dict[bytes, PendingRelease] = {}
        self._tombstones: deque[bytes] = deque(maxlen=self.limits.max_late_release_ring)
        self._late_release_ring: deque[dict[str, Any]] = deque(
            maxlen=self.limits.max_late_release_ring
        )
        self._events: dict[bytes, threading.Event] = {}
        self._active_leases = 0
        self._in_progress: dict[tuple[str, str, int], bytes] = {}
        self.counters = {
            "publishes": 0,
            "failed_publishes": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "reads": 0,
            "bytes_read": 0,
            "invalidations": 0,
            "late_releases_ignored": 0,
            "cross_tenant_rejections": 0,
            "integrity_rejections": 0,
        }
        self._closed = False

    # ------------------------------------------------------------------ tenants
    def register_tenant(self, tenant_id: str, *, enabled: bool = True) -> None:
        if not tenant_id or len(tenant_id.encode()) > self.limits.max_tenant_len:
            raise ValueError("invalid tenant_id")
        with self._lock:
            self._tenants.setdefault(
                tenant_id,
                {"enabled": enabled, "created": self._clock(), "hits": 0},
            )
            self._tenants[tenant_id]["enabled"] = enabled

    def set_tenant_enabled(self, tenant_id: str, enabled: bool) -> None:
        with self._lock:
            if tenant_id not in self._tenants:
                raise TenantIsolationError(f"unknown tenant {tenant_id!r}")
            self._tenants[tenant_id]["enabled"] = enabled

    def _require_tenant(self, tenant_id: str) -> dict[str, Any]:
        tenant = self._tenants.get(tenant_id)
        if tenant is None:
            self.counters["cross_tenant_rejections"] += 1
            raise TenantIsolationError(f"unknown tenant {tenant_id!r}")
        if not tenant["enabled"]:
            self.counters["cross_tenant_rejections"] += 1
            raise TenantIsolationError(f"tenant {tenant_id!r} is disabled")
        return tenant

    # ------------------------------------------------------------- publishing
    def begin_writer(
        self,
        *,
        tenant_id: str,
        key: str,
        generation: int,
        owner: str = "worker",
        payload_len: int,
        snapshot_id: bytes | None = None,
    ) -> WriterSession:
        if not key or len(key.encode()) > self.limits.max_key_len:
            raise ValueError("invalid key")
        if generation < 1:
            raise ValueError("generation must be >= 1")
        if payload_len < 0 or payload_len > self.limits.max_snapshot_bytes:
            raise CapacityExceededError(
                f"payload_len {payload_len} exceeds max_snapshot_bytes "
                f"{self.limits.max_snapshot_bytes}"
            )
        with self._lock:
            self._require_tenant(tenant_id)
            self._check_generation_monotonic(tenant_id, key, generation)
            progress_key = (tenant_id, key, generation)
            in_progress_sid = self._in_progress.get(progress_key)
            if in_progress_sid is not None:
                raise GenerationConflictError(
                    f"generation {generation} for {tenant_id}/{key} already has "
                    f"an in-progress owner {in_progress_sid.hex()[:12]}"
                )
            self._evict_drainable_locked(tenant_id, key)
            versions = self._versions.get((tenant_id, key))
            retained_for_key = len(versions) if versions else 0
            current_sid = self._current.get((tenant_id, key))
            current_record = (
                self._records.get(current_sid) if current_sid else None
            )
            # Publishing adds one record; the old current becomes superseded
            # and is reclaimed immediately when it has no pinned leases.
            projected = retained_for_key + 1
            if current_record is not None and current_record.lease_count == 0:
                projected -= 1
            if projected > self.limits.max_versions_per_key:
                raise CapacityExceededError(
                    f"max_versions_per_key={self.limits.max_versions_per_key} "
                    f"would be exceeded for {tenant_id}/{key} by generation "
                    f"{generation}; release pinned old leases first"
                )
            active_records = sum(
                1
                for rec in self._records.values()
                if rec.state not in (SnapshotState.RECLAIMED, SnapshotState.FAILED)
            )
            if active_records + 1 > self.limits.max_snapshot_versions:
                raise CapacityExceededError(
                    f"max_snapshot_versions={self.limits.max_snapshot_versions} exceeded"
                )
            sid = snapshot_id or new_snapshot_id()
            reserved: list[str] = []
            try:
                self.budget.acquire("fd")
                self.budget.acquire("version")
                self.budget.acquire_bytes(payload_len)
                reserved = ["fd", "version", "bytes"]
                writer = WriterSession(
                    self,
                    tenant_id=tenant_id,
                    key=key,
                    generation=generation,
                    owner=owner,
                    expected_payload_len=payload_len,
                    snapshot_id=sid,
                )
            except Exception:
                for kind in reversed(reserved):
                    if kind == "bytes":
                        self.budget.release_bytes(payload_len)
                    else:
                        self.budget.release(kind)
                raise
            self._in_progress[progress_key] = sid
            self._events[sid] = threading.Event()
            self.audit.add(
                event="writer-begin",
                tenant=tenant_id,
                key=key,
                generation=generation,
                owner=owner,
                snapshot_id=sid.hex(),
                payload_len=payload_len,
            )
            return writer

    def _check_generation_monotonic(
        self, tenant_id: str, key: str, generation: int
    ) -> None:
        current_id = self._current.get((tenant_id, key))
        if current_id is None:
            return
        current = self._records.get(current_id)
        if current is not None and generation <= current.generation:
            raise GenerationConflictError(
                f"generation {generation} for {tenant_id}/{key} is not newer than "
                f"current {current.generation}"
            )
        versions = self._versions.get((tenant_id, key))
        if versions and generation <= self._records[versions[-1]].generation:
            raise GenerationConflictError(
                f"generation {generation} collides with retained versions"
            )

    def publish(
        self,
        *,
        tenant_id: str,
        key: str,
        generation: int,
        payload: bytes,
        owner: str = "producer",
        snapshot_id: bytes | None = None,
    ) -> SnapshotRecord:
        """One-shot safe publish of a complete payload."""
        writer = self.begin_writer(
            tenant_id=tenant_id,
            key=key,
            generation=generation,
            owner=owner,
            payload_len=len(payload),
            snapshot_id=snapshot_id,
        )
        try:
            writer.write_payload(0, payload)
            return writer.complete()
        except BaseException:
            self.counters["failed_publishes"] += 1
            writer.discard("publish-failed")
            self._rollback_reservation(writer)
            raise

    def _rollback_reservation(self, writer: WriterSession) -> None:
        # begin_writer reserved fd+version+bytes; a failed completion must give
        # them back.  Successful completion transfers the reservation to the
        # record and calls _commit_reservation instead.
        if not writer.completed and not writer.closed:
            writer.discard("rollback")
        self._in_progress.pop(
            (writer.tenant_id, writer.key, writer.generation), None
        )
        self.budget.release("fd")
        self.budget.release("version")
        self.budget.release_bytes(writer.expected_payload_len)
        self._events.pop(writer.snapshot_id, None)

    def _register_completed(
        self,
        *,
        writer: WriterSession,
        envelope: Envelope,
        seals: int,
        identity: core.MemfdIdentity,
    ) -> SnapshotRecord:
        with self._lock:
            self._in_progress.pop(
                (writer.tenant_id, writer.key, writer.generation), None
            )
            record = SnapshotRecord(
                snapshot_id=writer.snapshot_id,
                tenant_id=writer.tenant_id,
                key=writer.key,
                generation=writer.generation,
                owner=writer.owner,
                envelope=envelope,
                master_fd=writer.fd,
                seals=seals,
                state=SnapshotState.ACTIVE,
                created_monotonic=self._clock(),
                sealed_monotonic=self._clock(),
                published_monotonic=self._clock(),
                inode=(identity.st_dev, identity.st_ino),
            )
            # Long-lived read-only mapping for in-process cache reads.
            self.budget.acquire("mapping")
            try:
                record.read_mapping = core.map_payload_readonly(
                    writer.fd, envelope.payload_len
                )
            except Exception:
                self.budget.release("mapping")
                core.close_fd(writer.fd)
                writer.closed = True
                raise
            self._records[record.snapshot_id] = record
            versions = self._versions.setdefault((record.tenant_id, record.key), deque())
            versions.append(record.snapshot_id)
            self._current[(record.tenant_id, record.key)] = record.snapshot_id
            self.counters["publishes"] += 1
            self.audit.add(
                event="published",
                tenant=record.tenant_id,
                key=record.key,
                generation=record.generation,
                snapshot_id=record.snapshot_id.hex(),
                seals=seals,
                inode=f"{identity.st_dev}:{identity.st_ino}",
                payload_len=envelope.payload_len,
            )
            self._condition.notify_all()
            # A new generation supersedes the previous current.  Drain-only
            # old records are reclaimed immediately; pinned ones stay bounded
            # by max_versions_per_key / total version cap.
            self._supersede_previous_locked(record.tenant_id, record.key,
                                             record.snapshot_id)
            return record

    def _evict_drainable_locked(self, tenant_id: str, key: str) -> None:
        versions = self._versions.get((tenant_id, key))
        if not versions:
            return
        for sid in list(versions):
            record = self._records.get(sid)
            if (
                record is not None
                and record.lease_count == 0
                and record.state in (
                    SnapshotState.SUPERSEDED,
                    SnapshotState.INVALIDATED,
                )
            ):
                self._reclaim_locked(record, reason="drainable-eviction")

    def _supersede_previous_locked(
        self, tenant_id: str, key: str, new_sid: bytes
    ) -> None:
        for sid in list(self._versions.get((tenant_id, key), ())):
            if sid == new_sid:
                continue
            old = self._records.get(sid)
            if old is None or old.state not in (SnapshotState.ACTIVE,):
                continue
            old.state = SnapshotState.SUPERSEDED
            old.invalidated_monotonic = self._clock()
            self.audit.add(
                event="superseded",
                tenant=tenant_id,
                key=key,
                generation=old.generation,
                by_generation=self._records[new_sid].generation,
                snapshot_id=sid.hex(),
            )
            if not old.leases and old.read_mapping is not None:
                self._reclaim_locked(old, reason="superseded-no-leases")

    def _enforce_version_caps_locked(self, tenant_id: str, key: str) -> None:
        versions = self._versions.get((tenant_id, key))
        if not versions:
            return
        while len(versions) > self.limits.max_versions_per_key:
            oldest_id = versions[0]
            oldest = self._records.get(oldest_id)
            if oldest is not None and oldest.lease_count == 0:
                versions.popleft()
                self._reclaim_locked(oldest, reason="version-cap")
            else:
                raise CapacityExceededError(
                    f"max_versions_per_key={self.limits.max_versions_per_key} "
                    f"reached for {tenant_id}/{key} with pinned old generations"
                )
        total = sum(
            1 for rec in self._records.values()
            if rec.state not in (SnapshotState.RECLAIMED, SnapshotState.FAILED)
        )
        if total > self.limits.max_snapshot_versions:
            raise CapacityExceededError(
                f"max_snapshot_versions={self.limits.max_snapshot_versions} exceeded"
            )

    # ----------------------------------------------------------------- reads
    def current_record(self, tenant_id: str, key: str) -> SnapshotRecord | None:
        with self._lock:
            sid = self._current.get((tenant_id, key))
            return self._records.get(sid) if sid else None

    def current_generation(self, tenant_id: str, key: str) -> int | None:
        record = self.current_record(tenant_id, key)
        return record.generation if record else None

    def is_current(self, tenant_id: str, key: str, snapshot_id: bytes) -> bool:
        with self._lock:
            return self._current.get((tenant_id, key)) == snapshot_id

    def read_current(
        self, tenant_id: str, key: str, offset: int, length: int,
        *, holder: str = "cache-node",
    ) -> bytes:
        """Service-side zero-copy-ish read through the node's RO mapping."""
        with self._lock:
            tenant = self._require_tenant(tenant_id)
            sid = self._current.get((tenant_id, key))
            if sid is None:
                self.counters["cache_misses"] += 1
                tenant["hits"] = tenant.get("hits", 0)
                raise KeyError(f"no current snapshot for {tenant_id}/{key}")
            record = self._records[sid]
            if record.state != SnapshotState.ACTIVE or record.read_mapping is None:
                self.counters["cache_misses"] += 1
                raise KeyError(
                    f"current snapshot {sid.hex()} not readable ({record.state.value})"
                )
            mapping = record.read_mapping
            payload_total = record.envelope.payload_len
            if offset < 0 or length < 0 or offset + length > payload_total:
                raise SnapshotBoundsError(
                    f"read [{offset}:{offset + length}) outside payload {payload_total}"
                )
            data = mapping[offset : offset + length]
            self.counters["cache_hits"] += 1
            self.counters["reads"] += 1
            self.counters["bytes_read"] += len(data)
            tenant["hits"] = tenant.get("hits", 0) + 1
            return data

    def acquire_session(
        self,
        tenant_id: str,
        key: str,
        *,
        holder: str = "worker",
        generation: int | None = None,
        snapshot_id: bytes | None = None,
    ) -> ConsumerSession:
        """Pin a generation with a private FD dup + RO mapping (worker lease)."""
        with self._lock:
            self._require_tenant(tenant_id)
            if snapshot_id is not None:
                record = self._records.get(snapshot_id)
                if record is None or record.tenant_id != tenant_id or record.key != key:
                    self.counters["cross_tenant_rejections"] += 1
                    raise TenantIsolationError(
                        "snapshot capability does not belong to tenant/key"
                    )
            elif generation is not None:
                record = self._find_generation_locked(tenant_id, key, generation)
                if record is None:
                    raise KeyError(
                        f"generation {generation} not retained for {tenant_id}/{key}"
                    )
                if record.state not in (
                    SnapshotState.ACTIVE,
                    SnapshotState.SUPERSEDED,
                    SnapshotState.INVALIDATED,
                ):
                    raise StaleGenerationError(
                        f"generation {generation} is {record.state.value}"
                    )
            else:
                sid = self._current.get((tenant_id, key))
                if sid is None:
                    self.counters["cache_misses"] += 1
                    raise KeyError(f"no current snapshot for {tenant_id}/{key}")
                record = self._records[sid]
            if record.lease_count >= self.limits.max_leases_per_snapshot:
                raise CapacityExceededError(
                    f"max_leases_per_snapshot={self.limits.max_leases_per_snapshot}"
                )
            if self._active_leases >= self.limits.max_active_leases:
                raise CapacityExceededError(
                    f"max_active_leases={self.limits.max_active_leases} reached"
                )
            acquired: list[str] = []
            dup_fd = -1
            mapping: mmap.mmap | None = None
            try:
                self.budget.acquire("fd")
                self.budget.acquire("mapping")
                acquired.extend(["fd", "mapping"])
                dup_fd = core.os.dup(record.master_fd)
                mapping = core.map_payload_readonly(
                    dup_fd, record.envelope.payload_len
                )
            except Exception:
                if mapping is not None:
                    mapping.close()
                core.close_fd(dup_fd if dup_fd >= 0 else None)
                for kind in reversed(acquired):
                    self.budget.release(kind)
                raise
            lease = Lease(
                lease_id=new_lease_id(),
                snapshot_id=record.snapshot_id,
                tenant_id=tenant_id,
                key=key,
                generation=record.generation,
                holder=holder,
                fd=dup_fd,
                mapping=mapping,
                acquired_monotonic=self._clock(),
                payload_size=record.envelope.payload_len,
            )
            record.leases[lease.lease_id] = lease
            self._active_leases += 1
            self.audit.add(
                event="lease-acquired",
                tenant=tenant_id,
                key=key,
                generation=record.generation,
                lease_id=lease.lease_id,
                holder=holder,
            )
            return ConsumerSession(self, lease)

    def _find_generation_locked(
        self, tenant_id: str, key: str, generation: int
    ) -> SnapshotRecord | None:
        for sid in self._versions.get((tenant_id, key), ()):
            record = self._records.get(sid)
            if record is not None and record.generation == generation:
                return record
        return None

    # ------------------------------------------------------------- release
    def release_lease(self, lease: Lease) -> None:
        with self._lock:
            if lease.released:
                return
            lease.released = True
            record = self._records.get(lease.snapshot_id)
            if record is not None:
                record.leases.pop(lease.lease_id, None)
            lease.close()
            self.budget.release("mapping")
            self.budget.release("fd")
            self._active_leases = max(0, self._active_leases - 1)
            self.audit.add(
                event="lease-released",
                tenant=lease.tenant_id,
                key=lease.key,
                generation=lease.generation,
                lease_id=lease.lease_id,
            )
            if record is not None and record.lease_count == 0:
                if record.state in (
                    SnapshotState.INVALIDATED,
                    SnapshotState.SUPERSEDED,
                ):
                    self._reclaim_locked(record, reason=f"drained-{record.state.value}")
                self._condition.notify_all()

    def release_external(
        self,
        snapshot_id_hex: str,
        lease_id: str | None = None,
        *,
        source: str = "late-message",
    ) -> ReleaseOutcome:
        """Process a release message that may arrive late or duplicated.

        This never closes a snapshot that still has active leases and never
        touches a different snapshot: the snapshot id is the only key.
        """
        try:
            sid = bytes.fromhex(snapshot_id_hex)
        except ValueError:
            self.counters["late_releases_ignored"] += 1
            return ReleaseOutcome("invalid-id", lease_id, snapshot_id_hex,
                                 "snapshot id is not hex")
        with self._lock:
            record = self._records.get(sid)
            if record is None or record.state == SnapshotState.RECLAIMED:
                self.counters["late_releases_ignored"] += 1
                self._late_release_ring.append(
                    {
                        "snapshot_id": snapshot_id_hex,
                        "lease_id": lease_id,
                        "source": source,
                        "reason": "unknown-or-reclaimed-snapshot",
                        "monotonic": self._clock(),
                    }
                )
                return ReleaseOutcome(
                    "unknown-snapshot", lease_id, snapshot_id_hex,
                    "late release ignored; no descriptor closed",
                )
            if lease_id is None:
                self.counters["late_releases_ignored"] += 1
                self._late_release_ring.append(
                    {"snapshot_id": snapshot_id_hex, "reason": "missing-lease-id"}
                )
                return ReleaseOutcome("ignored", None, snapshot_id_hex,
                                      "release without lease id")
            lease = record.leases.get(lease_id)
            if lease is None:
                self.counters["late_releases_ignored"] += 1
                self._late_release_ring.append(
                    {
                        "snapshot_id": snapshot_id_hex,
                        "lease_id": lease_id,
                        "source": source,
                        "reason": "unknown-or-duplicate-lease",
                        "monotonic": self._clock(),
                    }
                )
                return ReleaseOutcome(
                    "duplicate-lease", lease_id, snapshot_id_hex,
                    "lease already released or unknown; nothing closed",
                )
            # The lease is still tracked: normal reference-counted release.
            self.release_lease(lease)
            return ReleaseOutcome("released", lease_id, snapshot_id_hex,
                                  "lease released")

    def late_release_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._late_release_ring)

    # ---------------------------------------------------------- invalidation
    def invalidate(
        self, tenant_id: str, key: str | None = None, *, reason: str = "explicit"
    ) -> list[SnapshotRecord]:
        """Fence old generations within the registry synchronously.

        Returns the records moved to INVALIDATED.  The current index is
        removed under the lock, so new acquires/reads can never see the old
        generation after this call returns; waiters are signalled immediately.
        """
        invalidated: list[SnapshotRecord] = []
        with self._lock:
            self._require_tenant(tenant_id)
            if key is not None:
                targets = []
                sid = self._current.get((tenant_id, key))
                if sid is not None:
                    targets.append(self._records[sid])
            else:
                targets = [
                    rec
                    for (tid, _k), sid in list(self._current.items())
                    if tid == tenant_id
                    for rec in [self._records.get(sid)]
                    if rec is not None
                ]
            for record in targets:
                if record.state != SnapshotState.ACTIVE:
                    continue
                if record.lease_count > 0:
                    # Reserve the bounded pending-release slot before mutating.
                    self.budget.acquire("pending")
                record.state = SnapshotState.INVALIDATED
                record.invalidated_monotonic = self._clock()
                self._current.pop((record.tenant_id, record.key), None)
                event = self._events.get(record.snapshot_id)
                if event is not None:
                    event.set()
                self.counters["invalidations"] += 1
                self.audit.add(
                    event="invalidated",
                    tenant=record.tenant_id,
                    key=record.key,
                    generation=record.generation,
                    snapshot_id=record.snapshot_id.hex(),
                    leases=record.lease_count,
                    reason=reason,
                )
                if record.lease_count == 0:
                    # Nothing drains: reclaim synchronously; no pending record.
                    self._reclaim_locked(record, reason="invalidated-no-leases")
                else:
                    self._pending[record.snapshot_id] = PendingRelease(
                        snapshot_id=record.snapshot_id,
                        tenant_id=record.tenant_id,
                        key=record.key,
                        generation=record.generation,
                        reason=reason,
                        invalidated_monotonic=record.invalidated_monotonic,
                        leases_at_invalidation=record.lease_count,
                    )
                invalidated.append(record)
            self._condition.notify_all()
        return invalidated

    def invalidation_event(self, snapshot_id: bytes) -> threading.Event:
        with self._lock:
            event = self._events.get(snapshot_id)
            if event is None:
                event = threading.Event()
                self._events[snapshot_id] = event
            return event

    def wait_invalidation(
        self, snapshot_id: bytes, timeout: float | None = None
    ) -> float:
        """Wait for invalidation; return elapsed seconds (or timeout)."""
        event = self.invalidation_event(snapshot_id)
        deadline = timeout if timeout is not None else self.limits.invalidation_deadline_s
        start = self._clock()
        event.wait(deadline)
        return self._clock() - start

    def pending_release_count(self) -> int:
        with self._lock:
            return len(self._pending)

    # -------------------------------------------------------------- reclaim
    def _reclaim_locked(self, record: SnapshotRecord, *, reason: str) -> None:
        if record.state == SnapshotState.RECLAIMED:
            return
        if record.lease_count:
            return
        record.state = SnapshotState.RECLAIMED
        if record.read_mapping is not None:
            try:
                record.read_mapping.close()
            except (BufferError, ValueError):
                pass
            record.read_mapping = None
            self.budget.release("mapping")
        core.close_fd(record.master_fd)
        record.master_fd = -1
        self.budget.release("fd")
        self.budget.release("version")
        self.budget.release_bytes(record.envelope.payload_len)
        pending = self._pending.pop(record.snapshot_id, None)
        if pending is not None:
            self.budget.release("pending")
        self._tombstones.append(record.snapshot_id)
        self._events.pop(record.snapshot_id, None)
        versions = self._versions.get((record.tenant_id, record.key))
        if versions and record.snapshot_id in versions:
            try:
                versions.remove(record.snapshot_id)
            except ValueError:
                pass
        self._records.pop(record.snapshot_id, None)
        self.audit.add(
            event="reclaimed",
            tenant=record.tenant_id,
            key=record.key,
            generation=record.generation,
            snapshot_id=record.snapshot_id.hex(),
            reason=reason,
        )

    def reclaim_all(self) -> None:
        with self._lock:
            for record in list(self._records.values()):
                for lease in list(record.leases.values()):
                    lease.close()
                record.leases.clear()
                self.budget.release("mapping") if record.read_mapping else None
                if record.read_mapping is not None:
                    try:
                        record.read_mapping.close()
                    except (BufferError, ValueError):
                        pass
                    record.read_mapping = None
                core.close_fd(record.master_fd)
                record.master_fd = -1
                record.state = SnapshotState.RECLAIMED
            self._records.clear()
            self._current.clear()
            self._versions.clear()
            self._pending.clear()
            self._events.clear()
            self._in_progress.clear()
            self._active_leases = 0
            self._closed = True

    # ------------------------------------------------------------- reporting
    def metrics(self) -> dict[str, Any]:
        with self._lock:
            fd_count = -1
            memfd_maps = 0
            try:
                fd_count = len(os.listdir(f"/proc/{os.getpid()}/fd"))
                for line in open(f"/proc/{os.getpid()}/maps", encoding="utf-8"):
                    if "/memfd:" in line:
                        memfd_maps += 1
            except OSError:
                pass
            return {
                "counters": dict(self.counters),
                "budget": self.budget.snapshot(),
                "tenants": len(self._tenants),
                "retained_records": len(self._records),
                "active_leases": self._active_leases,
                "pending_releases": len(self._pending),
                "late_release_events": len(self._late_release_ring),
                "audit_events": len(self.audit),
                "process_fd_count": fd_count,
                "process_memfd_mapping_vmas": memfd_maps,
            }

    def trace_events(self) -> list[dict[str, Any]]:
        return self.audit.list()
