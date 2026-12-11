"""Hard resource budgets and SLO gates.

Every resource that can grow without bound in the failure narrative is
accounted here: open snapshot descriptors, mmap mappings, retained snapshot
versions, pending-release records and payload bytes.  Acquisitions are hard
enforced; the budget also keeps high-water marks for the acceptance report.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field

from .errors import CapacityExceededError


@dataclass(frozen=True)
class Limits:
    """Operational limits.  Defaults are deliberately small enough to test."""

    max_snapshot_bytes: int = 4 * 1024 * 1024
    max_tenant_len: int = 64
    max_key_len: int = 64
    header_size: int = 512
    max_control_frame_bytes: int = 1 << 20

    # Tracked kernel resources inside the cache/coordinator process.
    max_snapshot_fds: int = 256
    max_mappings: int = 256

    # Snapshot version registry.
    max_snapshot_versions: int = 128
    max_versions_per_key: int = 8
    max_leases_per_snapshot: int = 64

    # Late release / drain bookkeeping.
    max_pending_release_records: int = 1024
    max_late_release_ring: int = 4096
    max_audit_events: int = 4096
    max_active_leases: int = 4096

    # Memory.
    max_total_payload_bytes: int = 64 * 1024 * 1024

    # Timing / SLO gates from the task boundary.
    invalidation_deadline_s: float = 1.0
    handoff_deadline_s: float = 5.0
    ticket_ttl_s: float = 30.0

    # Read performance gates: secured path must keep >= 80% of raw baseline
    # throughput and its P99 may grow by at most 15%.
    throughput_gate: float = 0.80
    p99_overhead_gate: float = 1.15

    # Benchmark shape.
    benchmark_rounds: int = 7
    benchmark_ops_per_round: int = 12000
    benchmark_record_bytes: int = 4096
    benchmark_payload_bytes: int = 1 << 20


# Kind -> (counter attribute name, limit attribute name).
_COUNT_LIMITS = {
    "fd": "max_snapshot_fds",
    "mapping": "max_mappings",
    "version": "max_snapshot_versions",
    "pending": "max_pending_release_records",
}


class ResourceBudget:
    """Thread-safe hard cap accounting with high-water marks."""

    def __init__(self, limits: Limits | None = None) -> None:
        self.limits = limits or Limits()
        self._lock = threading.Lock()
        self._counts: dict[str, int] = {kind: 0 for kind in _COUNT_LIMITS}
        self._high_water: dict[str, int] = {kind: 0 for kind in _COUNT_LIMITS}
        self._payload_bytes = 0
        self._payload_high_water = 0
        self._rejected = 0

    def acquire(self, kind: str, amount: int = 1) -> None:
        if kind not in _COUNT_LIMITS:
            raise KeyError(f"unknown resource kind: {kind}")
        if amount < 0:
            raise ValueError("amount must be non-negative")
        limit = getattr(self.limits, _COUNT_LIMITS[kind])
        with self._lock:
            if self._counts[kind] + amount > limit:
                self._rejected += 1
                raise CapacityExceededError(
                    f"resource cap exceeded for {kind}: "
                    f"{self._counts[kind]} + {amount} > {limit}"
                )
            self._counts[kind] += amount
            self._high_water[kind] = max(self._high_water[kind], self._counts[kind])

    def release(self, kind: str, amount: int = 1) -> None:
        if kind not in _COUNT_LIMITS:
            raise KeyError(f"unknown resource kind: {kind}")
        with self._lock:
            self._counts[kind] = max(0, self._counts[kind] - amount)

    def acquire_bytes(self, num_bytes: int) -> None:
        if num_bytes < 0:
            raise ValueError("byte count must be non-negative")
        with self._lock:
            if self._payload_bytes + num_bytes > self.limits.max_total_payload_bytes:
                self._rejected += 1
                raise CapacityExceededError(
                    "payload byte cap exceeded: "
                    f"{self._payload_bytes} + {num_bytes} > "
                    f"{self.limits.max_total_payload_bytes}"
                )
            self._payload_bytes += num_bytes
            self._payload_high_water = max(
                self._payload_high_water, self._payload_bytes
            )

    def release_bytes(self, num_bytes: int) -> None:
        with self._lock:
            self._payload_bytes = max(0, self._payload_bytes - num_bytes)

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            result = {f"{kind}_count": value for kind, value in self._counts.items()}
            result.update(
                {f"{kind}_high_water": value for kind, value in self._high_water.items()}
            )
            result["payload_bytes"] = self._payload_bytes
            result["payload_high_water_bytes"] = self._payload_high_water
            result["rejected_acquisitions"] = self._rejected
            result["limits"] = {
                **{
                    f"max_{kind}": getattr(self.limits, attr)
                    for kind, attr in _COUNT_LIMITS.items()
                },
                "max_total_payload_bytes": self.limits.max_total_payload_bytes,
            }
            return result


class AuditRing:
    """Bounded audit/event ring so diagnostics cannot grow without limit."""

    def __init__(self, capacity: int = 4096) -> None:
        self.capacity = capacity
        self._events: list[dict] = []
        self._lock = threading.Lock()
        self._dropped = 0

    def add(self, **event: object) -> None:
        with self._lock:
            self._events.append(event)
            if len(self._events) > self.capacity:
                excess = len(self._events) - self.capacity
                del self._events[:excess]
                self._dropped += excess

    def list(self) -> list[dict]:
        with self._lock:
            return list(self._events)

    def __len__(self) -> int:
        with self._lock:
            return len(self._events)

    @property
    def dropped(self) -> int:
        return self._dropped
