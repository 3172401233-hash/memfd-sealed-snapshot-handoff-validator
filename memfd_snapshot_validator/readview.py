"""Lean worker read view over a validated sealed snapshot lease.

The expensive security work (envelope HMAC, payload digest, ticket and seal
checks) happens once at handoff/acquisition.  The data plane only performs a
cached bounds check and a direct read-only mmap slice of the page-aligned
payload region, keeping the secured read path close to the raw baseline.
"""

from __future__ import annotations

import mmap
from typing import Any

from .errors import SnapshotBoundsError, LeaseError


class SnapshotReadView:
    """Bounds-checked read-only view of one snapshot payload mapping."""

    __slots__ = ("_mapping", "_payload_size", "_generation", "_tenant_id",
                 "_key", "_snapshot_id_hex", "_closed")

    def __init__(
        self,
        mapping: mmap.mmap,
        payload_size: int,
        *,
        tenant_id: str,
        key: str,
        generation: int,
        snapshot_id_hex: str,
    ) -> None:
        self._mapping = mapping
        self._payload_size = payload_size
        self._generation = generation
        self._tenant_id = tenant_id
        self._key = key
        self._snapshot_id_hex = snapshot_id_hex
        self._closed = False

    @property
    def generation(self) -> int:
        return self._generation

    @property
    def tenant_id(self) -> str:
        return self._tenant_id

    @property
    def key(self) -> str:
        return self._key

    @property
    def snapshot_id_hex(self) -> str:
        return self._snapshot_id_hex

    @property
    def payload_size(self) -> int:
        return self._payload_size

    def read(self, offset: int, length: int) -> bytes:
        if self._closed:
            raise LeaseError("read view closed")
        end = offset + length
        if offset < 0 or length < 0 or end > self._payload_size:
            raise SnapshotBoundsError(
                f"read [{offset}:{end}) outside payload of {self._payload_size}"
            )
        return self._mapping[offset:end]

    def read_all(self) -> bytes:
        if self._closed:
            raise LeaseError("read view closed")
        return self._mapping[: self._payload_size]

    def close(self) -> None:
        self._closed = True

    def __enter__(self) -> "SnapshotReadView":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
