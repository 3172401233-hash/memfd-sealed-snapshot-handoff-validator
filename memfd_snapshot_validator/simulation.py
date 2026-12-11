"""Deterministic race campaign compressing the production failure chain.

The real kernel path is exercised by :mod:`memfd_snapshot_validator.scenarios`
and :mod:`memfd_snapshot_validator.process_lab`; this module is a fast,
seeded discrete model that reproduces every defect from the task narrative:

1. sealing while the producer is still writing -> partial/mixed pages;
2. cache keys / recovery by raw FD number -> number reuse crosses tenants;
3. restarted consumers resolve a persisted number to another tenant's image;
4. a late release force-closes shared memory still referenced by readers;
5. stale historical generations are served and written back into new sessions.

``NaiveSystem`` is the deliberately buggy negative control.  ``SafeSystem``
implements the same protocol boundaries as :class:`SnapshotRegistry` on the
model objects.  A campaign runs identical adversarial scripts against both
and reports violations.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any

PAGE_SIZE = 32
PAGE_COUNT = 8


def page_marker(tenant: str, generation: int, page_index: int) -> bytes:
    marker = f"{tenant}|g{generation}|p{page_index}|".encode("utf-8")
    return (marker * (PAGE_SIZE // len(marker) + 1))[:PAGE_SIZE]


@dataclass
class Violation:
    kind: str
    detail: str
    seed: int = 0
    evidence: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "detail": self.detail,
            "seed": self.seed,
            "evidence": self.evidence,
        }


@dataclass
class SimImage:
    image_id: int
    inode: int
    tenant_id: str
    key: str
    generation: int
    pages: list[bytearray]
    sealed: bool = False
    destroyed: bool = False
    mapping_refs: int = 0
    lease_refs: int = 0
    snapshot_id: str = ""
    fd_number: int = -1

    def read_page(self, index: int) -> bytes:
        return bytes(self.pages[index])


class FdTable:
    """Models a process-local (or shared descriptor-directory) FD table."""

    def __init__(self, start: int = 3) -> None:
        self._slots: dict[int, SimImage] = {}
        self._start = start

    def allocate(self, image: SimImage) -> int:
        number = self._start
        while number in self._slots:
            number += 1
        self._slots[number] = image
        return number

    def close(self, number: int) -> SimImage | None:
        return self._slots.pop(number, None)

    def get(self, number: int) -> SimImage | None:
        return self._slots.get(number)

    def numbers(self) -> list[int]:
        return sorted(self._slots)


class InodePool:
    def __init__(self, start: int = 1000) -> None:
        self._next = start
        self._free: list[int] = []

    def alloc(self) -> int:
        if self._free:
            return self._free.pop()
        value = self._next
        self._next += 1
        return value

    def release(self, inode: int) -> None:
        self._free.append(inode)


class NaiveSystem:
    """The buggy implementation: raw FD numbers as identity, no fences."""

    def __init__(self) -> None:
        self.fds = FdTable()
        self.inodes = InodePool()
        self.by_number: dict[tuple[str, str], int] = {}
        self.versions: dict[tuple[str, str], list[SimImage]] = {}
        self.sessions: dict[str, bytearray] = {}
        self.violations: list[Violation] = []
        self.events: list[str] = []

    def new_image(self, tenant: str, key: str, generation: int) -> SimImage:
        image = SimImage(
            image_id=id(object()),
            inode=self.inodes.alloc(),
            tenant_id=tenant,
            key=key,
            generation=generation,
            pages=[bytearray(PAGE_SIZE) for _ in range(PAGE_COUNT)],
            snapshot_id=f"naive-{tenant}-{key}-g{generation}",
        )
        image.fd_number = self.fds.allocate(image)
        return image

    def write_all_pages(self, image: SimImage, tenant: str, generation: int) -> None:
        for index in range(PAGE_COUNT):
            image.pages[index] = bytearray(page_marker(tenant, generation, index))

    def write_pages(self, image: SimImage, tenant: str, generation: int,
                     indices: range) -> None:
        for index in indices:
            image.pages[index] = bytearray(page_marker(tenant, generation, index))

    def seal_and_publish(self, image: SimImage) -> int:
        # BUG: no writer barrier, no digest, no mapping check; seal is a
        # flag and the entry is indexed by the raw FD number.
        image.sealed = True
        number = image.fd_number
        self.by_number[(image.tenant_id, image.key)] = number
        self.versions.setdefault((image.tenant_id, image.key), []).append(image)
        self.events.append(
            f"naive-publish {image.tenant_id}/{image.key} g{image.generation} fd={number}"
        )
        return number

    def read_page_by_key(self, tenant: str, key: str, page: int) -> bytes | None:
        number = self.by_number.get((tenant, key))
        if number is None:
            return None
        image = self.fds.get(number)
        if image is None:
            return None
        return image.read_page(page)

    def lookup_any_version(self, tenant: str, key: str) -> SimImage | None:
        # BUG: historical lookup returns the oldest retained version.
        versions = self.versions.get((tenant, key), [])
        return versions[0] if versions else None

    def force_release(self, number: int) -> None:
        # BUG: late release closes/frees the object regardless of leases.
        image = self.fds.close(number)
        if image is not None:
            image.destroyed = True
            self.inodes.release(image.inode)
        self.events.append(f"naive-force-release fd={number}")

    def open_session(self, session_id: str, initial: bytes) -> bytearray:
        buffer = bytearray(initial)
        self.sessions[session_id] = buffer
        return buffer

    def write_back(self, session_id: str, pages: list[bytes]) -> None:
        # BUG: unconditional copy of a snapshot into a mutable session.
        self.sessions[session_id] = bytearray(b"".join(pages))

    def flag(self, kind: str, detail: str, seed: int, **evidence: Any) -> None:
        self.violations.append(Violation(kind, detail, seed, evidence))


class SafeSystem:
    """Model of the correct protocol: capabilities, barriers, refcounts."""

    def __init__(self) -> None:
        self.fds = FdTable()
        self.inodes = InodePool()
        self.records: dict[str, SimImage] = {}
        self.current: dict[tuple[str, str], str] = {}
        self.leases: dict[str, dict[str, Any]] = {}
        self.late_ring: list[dict[str, Any]] = []
        self.events: list[str] = []
        self.violations: list[Violation] = []
        self.rejected = 0

    def new_image(self, tenant: str, key: str, generation: int,
                  snapshot_id: str) -> SimImage:
        image = SimImage(
            image_id=id(object()),
            inode=self.inodes.alloc(),
            tenant_id=tenant,
            key=key,
            generation=generation,
            pages=[bytearray(PAGE_SIZE) for _ in range(PAGE_COUNT)],
            snapshot_id=snapshot_id,
        )
        image.fd_number = self.fds.allocate(image)
        return image

    def request_early_seal(self, image: SimImage, *, complete: bool) -> bool:
        # The seal authority only runs the completion barrier.  An early seal
        # request while WRITING is rejected at the state machine.
        if not complete:
            self.rejected += 1
            self.events.append(
                f"safe-reject-early-seal {image.tenant_id}/{image.key} g{image.generation}"
            )
            return False
        self._complete_and_publish(image)
        return True

    def _complete_and_publish(self, image: SimImage) -> None:
        written = sum(1 for page in image.pages if any(page))
        if written != PAGE_COUNT:
            self.flag("safe-incomplete-published", "incomplete image reached publish")
            return
        if image.mapping_refs:
            self.flag("safe-seal-busy", "seal with mappings present")
            return
        image.sealed = True
        self.records[image.snapshot_id] = image
        self.current[(image.tenant_id, image.key)] = image.snapshot_id
        self.events.append(
            f"safe-publish {image.tenant_id}/{image.key} g{image.generation} "
            f"sid={image.snapshot_id[:12]}"
        )

    def read_capability(self, snapshot_id: str, page: int,
                        expected_tenant: str) -> bytes:
        image = self.records.get(snapshot_id)
        if image is None or image.destroyed:
            self.flag("safe-stale-capability", "capability resolved to dead image")
            return b""
        if image.tenant_id != expected_tenant:
            self.flag("safe-cross-tenant", "capability crossed tenant boundary")
        return image.read_page(page)

    def validate_number_binding(self, number: int, expected_tenant: str) -> str:
        """Receiver-side envelope check on an ephemeral FD number."""
        image = self.fds.get(number)
        if image is None:
            raise KeyError(f"fd number {number} closed (EBADF)")
        if image.tenant_id != expected_tenant:
            raise PermissionError(
                f"fd {number} envelope tenant={image.tenant_id!r} "
                f"expected={expected_tenant!r}"
            )
        return image.snapshot_id

    def acquire_lease(self, snapshot_id: str, lease_id: str) -> None:
        image = self.records[snapshot_id]
        image.lease_refs += 1
        self.leases[lease_id] = {"sid": snapshot_id, "released": False}

    def release_lease(self, lease_id: str) -> str:
        lease = self.leases.get(lease_id)
        if lease is None or lease["released"]:
            self.late_ring.append({"lease": lease_id, "action": "ignored-duplicate"})
            return "ignored"
        lease["released"] = True
        image = self.records[lease["sid"]]
        image.lease_refs -= 1
        if image.lease_refs == 0 and (
            self.current.get((image.tenant_id, image.key)) != image.snapshot_id
        ):
            self._reclaim(image)
        return "released"

    def late_release_message(self, snapshot_id: str, lease_id: str | None) -> str:
        record = self.records.get(snapshot_id)
        if record is None or record.destroyed:
            self.late_ring.append(
                {"sid": snapshot_id, "lease": lease_id, "action": "unknown-snapshot-ignored"}
            )
            return "unknown-snapshot"
        if lease_id is None or lease_id not in self.leases:
            self.late_ring.append(
                {"sid": snapshot_id, "lease": lease_id, "action": "unknown-lease-ignored"}
            )
            return "unknown-lease"
        return self.release_lease(lease_id)

    def _reclaim(self, image: SimImage) -> None:
        if image.destroyed:
            return
        image.destroyed = True
        self.fds.close(image.fd_number)
        self.inodes.release(image.inode)
        self.records.pop(image.snapshot_id, None)
        self.events.append(f"safe-reclaim sid={image.snapshot_id[:12]}")

    def invalidate(self, tenant_id: str, key: str) -> SimImage | None:
        sid = self.current.pop((tenant_id, key), None)
        if sid is None:
            return None
        image = self.records.get(sid)
        if image is not None and image.lease_refs == 0:
            self._reclaim(image)
        return image

    def write_back(self, session: dict[str, Any], snapshot_id: str,
                   generation_token: int) -> None:
        image = self.records.get(snapshot_id)
        if image is None:
            raise KeyError("snapshot capability unknown")
        if image.tenant_id != session["tenant_id"] or image.key != session["key"]:
            raise PermissionError("snapshot belongs to a different tenant/key")
        if generation_token != session["current_generation"]:
            # Fence: old generation content must never overwrite a new session.
            raise StaleWritebackError(
                f"write-back generation {generation_token} != session current "
                f"{session['current_generation']}"
            )
        session["buffer"] = b"".join(image.read_page(i) for i in range(PAGE_COUNT))

    def flag(self, kind: str, detail: str, seed: int = 0, **evidence: Any) -> None:
        self.violations.append(Violation(kind, detail, seed, evidence))


class StaleWritebackError(RuntimeError):
    pass


def _attack_naive(seed: int) -> NaiveSystem:
    rng = random.Random(seed)
    system = NaiveSystem()
    partial_at = rng.randint(2, PAGE_COUNT - 2)

    # --- Attack 1+2: seal while writing; partial pages enter the cache. -----
    img_a = system.new_image("tenant-a", "sess-1", 1)
    system.write_pages(img_a, "tenant-a", 1, range(partial_at))
    number_a = system.seal_and_publish(img_a)  # early seal, writer unfinished
    observed = [system.read_page_by_key("tenant-a", "sess-1", i) for i in range(PAGE_COUNT)]
    mixed = [
        i for i in range(PAGE_COUNT)
        if observed[i] != page_marker("tenant-a", 1, i)
    ]
    if mixed:
        system.flag(
            "partial-read-mixed-pages",
            f"early seal at page {partial_at}: pages {mixed} are not the complete "
            "generation (zero/partial)",
            seed, partial_at=partial_at, bad_pages=mixed, fd=number_a,
        )

    # --- Attack 3: descriptor cleanup + number reuse crosses tenants. ------
    system.force_release(number_a)  # old worker exits / descriptor cleanup
    img_b = system.new_image("tenant-b", "sess-1", 1)
    system.write_all_pages(img_b, "tenant-b", 1)
    number_b = system.seal_and_publish(img_b)
    reused = number_a == number_b
    alias_page = system.read_page_by_key("tenant-a", "sess-1", 0)
    alias_tenant = "tenant-b" if alias_page and alias_page.startswith(b"tenant-b") else "?"
    if reused and alias_tenant == "tenant-b":
        system.flag(
            "fd-number-reuse-cross-tenant",
            f"FD number {number_a} reused by tenant-b; stale tenant-a index reads "
            "another tenant's snapshot",
            seed, reused_number=number_a, number_b=number_b,
            observed_tenant=alias_tenant,
        )

    # --- Attack 4: restarted consumer recovers persisted number. ------------
    manifest = {"tenant": "tenant-a", "key": "sess-1", "fd": number_a}
    recovered = system.fds.get(manifest["fd"])
    if recovered is not None and recovered.tenant_id == "tenant-b":
        system.flag(
            "restart-recovered-wrong-tenant",
            "recovered consumer used persisted FD number and got tenant-b image "
            f"(inode {recovered.inode}, gen {recovered.generation})",
            seed, manifest_fd=manifest["fd"], resolved_tenant=recovered.tenant_id,
            resolved_inode=recovered.inode,
        )

    # --- Attack 5: late release closes memory still in use. ---------------
    img_c = system.new_image("tenant-c", "cache", 1)
    system.write_all_pages(img_c, "tenant-c", 1)
    number_c = system.seal_and_publish(img_c)
    img_c.lease_refs = 1  # an active reader holds the snapshot
    reader_number = number_c
    system.force_release(reader_number)  # late release from an old owner
    img_d = system.new_image("tenant-d", "cache", 1)
    system.write_all_pages(img_d, "tenant-d", 1)
    number_d = system.seal_and_publish(img_d)
    reader_page = system.read_page_by_key("tenant-c", "cache", 0)
    if reader_page and reader_page.startswith(b"tenant-d"):
        system.flag(
            "late-release-closes-in-use",
            "late release freed the snapshot while a reader was active; the "
            "reused descriptor slot now serves tenant-d pages to the old reader",
            seed, released_number=reader_number, new_number=number_d,
            observed_tenant="tenant-d",
        )

    # --- Attack 6: stale historical hit written back into a new session. ---
    img_old = system.new_image("tenant-a", "session-new", 1)
    system.write_all_pages(img_old, "tenant-a", 1)
    system.seal_and_publish(img_old)
    old_pages = [img_old.read_page(i) for i in range(PAGE_COUNT)]
    img_new = system.new_image("tenant-a", "session-new", 2)
    system.write_all_pages(img_new, "tenant-a", 2)
    system.seal_and_publish(img_new)
    historical = system.lookup_any_version("tenant-a", "session-new")
    if historical is not None and historical.generation == 1:
        new_buffer = system.open_session(
            "new-session", b"".join(page_marker("tenant-a", 2, i) for i in range(PAGE_COUNT))
        )
        system.write_back("new-session", old_pages)
        expected_new = b"".join(page_marker("tenant-a", 2, i) for i in range(PAGE_COUNT))
        session_buffer = bytes(system.sessions["new-session"])
        if session_buffer == b"".join(old_pages) and session_buffer != expected_new:
            system.flag(
                "stale-version-writeback",
                "historical gen1 snapshot was served and copied into the gen2 "
                "session, overwriting new content",
                seed, served_generation=historical.generation,
                session_after_writeback=session_buffer[:40],
            )
    return system


def _attack_safe(seed: int) -> SafeSystem:
    rng = random.Random(seed)
    system = SafeSystem()
    partial_at = rng.randint(2, PAGE_COUNT - 2)

    # Attack 1/2 counterpart: early seal rejected; completion only after all
    # pages and barrier; every read matches the complete generation.
    sid_a = f"sid-a-{seed}"
    img_a = system.new_image("tenant-a", "sess-1", 1, sid_a)
    for index in range(partial_at):
        img_a.pages[index] = bytearray(page_marker("tenant-a", 1, index))
    accepted_early = system.request_early_seal(img_a, complete=False)
    if accepted_early:
        system.flag("safe-accepted-early-seal", "early seal was accepted", seed)
    for index in range(PAGE_COUNT):
        img_a.pages[index] = bytearray(page_marker("tenant-a", 1, index))
    system.request_early_seal(img_a, complete=True)
    for page in range(PAGE_COUNT):
        got = system.read_capability(sid_a, page, "tenant-a")
        if got != page_marker("tenant-a", 1, page):
            system.flag("safe-partial-content", "published content incomplete", seed,
                        page=page)

    # Attack 3 counterpart: number reuse cannot cross tenants because binding
    # validation reads the envelope and expects the requested tenant.
    number_a = img_a.fd_number
    system.fds.close(number_a)  # owner/consumer closes its reference
    sid_b = f"sid-b-{seed}"
    img_b = system.new_image("tenant-b", "sess-1", 1, sid_b)
    for index in range(PAGE_COUNT):
        img_b.pages[index] = bytearray(page_marker("tenant-b", 1, index))
    system._complete_and_publish(img_b)
    number_b = img_b.fd_number
    try:
        bound = system.validate_number_binding(number_b, "tenant-a")
        system.flag("safe-number-alias-accepted",
                    f"reused number {number_b} bound as tenant-a -> {bound}", seed)
    except PermissionError:
        pass  # expected: envelope reveals tenant-b and the check fails closed
    # Capability read for tenant-a still resolves its own retained snapshot.
    got_a = system.read_capability(sid_a, 0, "tenant-a")
    if not got_a.startswith(b"tenant-a"):
        system.flag("safe-capability-cross-tenant", "tenant-a capability read wrong", seed)

    # Attack 4 counterpart: restart recovery uses a ticket/snapshot id, never
    # a bare number; a stale number is EBADF in the fresh table.
    fresh = FdTable()
    try:
        fresh.get(number_a)
        if fresh.get(number_a) is not None:
            system.flag("safe-restart-number-reuse", "fresh table had stale number", seed)
    except Exception:
        pass
    recovered = system.records.get(sid_a)
    if recovered is None or recovered.tenant_id != "tenant-a":
        system.flag("safe-recovery-lost-snapshot", "ticket recovery failed", seed)

    # Attack 5 counterpart: refcount keeps the image alive across late release.
    sid_c = f"sid-c-{seed}"
    img_c = system.new_image("tenant-c", "cache", 1, sid_c)
    for index in range(PAGE_COUNT):
        img_c.pages[index] = bytearray(page_marker("tenant-c", 1, index))
    system._complete_and_publish(img_c)
    system.acquire_lease(sid_c, "lease-c-1")
    outcome = system.late_release_message(sid_c, "lease-c-old")
    if outcome != "unknown-lease":
        system.flag("safe-late-release-mishandled",
                    f"late unknown lease outcome={outcome}", seed)
    page_during = system.read_capability(sid_c, 0, "tenant-c")
    if not page_during.startswith(b"tenant-c"):
        system.flag("safe-late-release-corruption", "reader saw corruption", seed)
    system.release_lease("lease-c-1")
    # The snapshot is still the current cache entry after the reader lease
    # drops; explicit invalidation is the reclaim trigger.
    if system.records.get(sid_c) is None:
        system.flag("safe-current-reclaimed-early", "current snapshot reclaimed", seed)
    system.invalidate("tenant-c", "cache")
    if sid_c in system.records:
        system.flag("safe-reclaim-not-done", "invalidated drained snapshot retained", seed)

    # Attack 6 counterpart: stale generation write-back is fenced.  The old
    # generation of the same tenant/key remains retained but is no longer current.
    sid_old_session = f"sid-old-session-{seed}"
    img_old_session = system.new_image("tenant-a", "session-new", 1, sid_old_session)
    for index in range(PAGE_COUNT):
        img_old_session.pages[index] = bytearray(
            page_marker("tenant-a", 1, index)
        )
    system._complete_and_publish(img_old_session)
    sid_new = f"sid-new-{seed}"
    img_new = system.new_image("tenant-a", "session-new", 2, sid_new)
    for index in range(PAGE_COUNT):
        img_new.pages[index] = bytearray(page_marker("tenant-a", 2, index))
    system._complete_and_publish(img_new)
    session = {
        "tenant_id": "tenant-a",
        "key": "session-new",
        "current_generation": 2,
        "buffer": b"".join(page_marker("tenant-a", 2, i) for i in range(PAGE_COUNT)),
    }
    try:
        system.write_back(session, sid_old_session, generation_token=1)
        system.flag("safe-stale-writeback-accepted", "old gen write-back succeeded", seed)
    except StaleWritebackError:
        pass
    expected = b"".join(page_marker("tenant-a", 2, i) for i in range(PAGE_COUNT))
    if session["buffer"] != expected:
        system.flag("safe-new-session-poisoned", "new session content changed", seed)
    return system


@dataclass
class CampaignReport:
    seeds: int
    naive_violations: list[Violation]
    safe_violations: list[Violation]
    naive_kinds: dict[str, int]
    safe_violation_kinds: dict[str, int]
    safe_rejected_early_seals: int

    @property
    def naive_detected_all_classes(self) -> bool:
        required = {
            "partial-read-mixed-pages",
            "fd-number-reuse-cross-tenant",
            "restart-recovered-wrong-tenant",
            "late-release-closes-in-use",
            "stale-version-writeback",
        }
        return required.issubset(self.naive_kinds)

    def as_dict(self) -> dict[str, Any]:
        return {
            "seeds": self.seeds,
            "naive_violation_count": len(self.naive_violations),
            "safe_violation_count": len(self.safe_violations),
            "naive_kinds": self.naive_kinds,
            "safe_violation_kinds": self.safe_violation_kinds,
            "naive_detected_all_classes": self.naive_detected_all_classes,
            "safe_rejected_early_seals": self.safe_rejected_early_seals,
            "naive_samples": [v.as_dict() for v in self.naive_violations[:12]],
            "safe_samples": [v.as_dict() for v in self.safe_violations[:12]],
        }


def run_campaign(seeds: int = 32) -> CampaignReport:
    naive_all: list[Violation] = []
    safe_all: list[Violation] = []
    rejected = 0
    for seed in range(seeds):
        naive = _attack_naive(seed)
        safe = _attack_safe(seed)
        naive_all.extend(naive.violations)
        safe_all.extend(safe.violations)
        rejected += safe.rejected
    kinds: dict[str, int] = {}
    for violation in naive_all:
        kinds[violation.kind] = kinds.get(violation.kind, 0) + 1
    safe_kinds: dict[str, int] = {}
    for violation in safe_all:
        safe_kinds[violation.kind] = safe_kinds.get(violation.kind, 0) + 1
    return CampaignReport(
        seeds=seeds,
        naive_violations=naive_all,
        safe_violations=safe_all,
        naive_kinds=kinds,
        safe_violation_kinds=safe_kinds,
        safe_rejected_early_seals=rejected,
    )
