"""Exception hierarchy for the sealed snapshot handoff system."""

from __future__ import annotations


class SnapshotError(Exception):
    """Base class for all snapshot protocol failures."""

    code = "snapshot-error"


class IncompleteSnapshotError(SnapshotError):
    """A snapshot was sealed/published before its content generation completed."""

    code = "incomplete-snapshot"


class SnapshotIntegrityError(SnapshotError):
    """Envelope HMAC, payload digest or size binding verification failed."""

    code = "snapshot-integrity"


class TenantIsolationError(SnapshotError):
    """A handle/frame resolves to a different tenant than the lease requested."""

    code = "tenant-isolation"


class TenantMismatchError(TenantIsolationError):
    """Received descriptor identity does not match the expected tenant."""

    code = "tenant-mismatch"


class StaleGenerationError(SnapshotError):
    """An operation tried to use or write back a non-current generation."""

    code = "stale-generation"


class GenerationConflictError(SnapshotError):
    """Two owners attempted to publish the same ``(tenant, key, generation)``."""

    code = "generation-conflict"


class SealBusyError(SnapshotError):
    """The kernel refused ``F_SEAL_WRITE`` because a mapping still exists."""

    code = "seal-busy"


class SealError(SnapshotError):
    """Sealing failed for any other reason."""

    code = "seal-failed"


class ProtocolError(SnapshotError):
    """A handoff frame was malformed, unauthenticated or missing its FD."""

    code = "protocol"


class CapacityExceededError(SnapshotError):
    """A hard resource cap (FDs, mappings, versions, pending records, bytes) hit."""

    code = "capacity-exceeded"


class SnapshotBoundsError(SnapshotError):
    """A read offset/length falls outside the snapshot payload."""

    code = "bounds"


class LeaseError(SnapshotError):
    """A lease is unknown, released or used incorrectly."""

    code = "lease"
