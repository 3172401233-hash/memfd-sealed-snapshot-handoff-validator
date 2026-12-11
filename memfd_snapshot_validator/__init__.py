"""Multi-tenant sealed memfd snapshot handoff validator.

The package implements a bounded, generation-fenced snapshot cache built on
Linux ``memfd_create`` + ``F_SEAL_WRITE`` and ``SCM_RIGHTS`` descriptor
handoff, together with a deterministic race model (naive negative control),
real multi-process lab, benchmarks and acceptance report.
"""

from .errors import (
    CapacityExceededError,
    IncompleteSnapshotError,
    ProtocolError,
    SealBusyError,
    SnapshotError,
    SnapshotIntegrityError,
    StaleGenerationError,
    TenantIsolationError,
)
from .limits import Limits, ResourceBudget

__version__ = "1.0.0"
__all__ = [
    "CapacityExceededError",
    "IncompleteSnapshotError",
    "Limits",
    "ProtocolError",
    "ResourceBudget",
    "SealBusyError",
    "SnapshotError",
    "SnapshotIntegrityError",
    "StaleGenerationError",
    "TenantIsolationError",
    "__version__",
]
