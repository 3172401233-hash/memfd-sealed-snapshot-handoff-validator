"""Digest, HMAC and capability-identifier helpers (stdlib only)."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from typing import Iterable

DIGEST_SIZE = 32


def content_digest(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=DIGEST_SIZE).digest()


def content_digest_hex(data: bytes) -> str:
    return content_digest(data).hex()


def hmac_digest(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hmac_hex(key: bytes, data: bytes) -> str:
    return hmac_digest(key, data).hex()


def constant_time_equal(left: bytes, right: bytes) -> bool:
    return hmac.compare_digest(left, right)


def new_snapshot_id() -> bytes:
    """128-bit unguessable capability identifier, never an FD number."""
    return secrets.token_bytes(16)


def new_lease_id() -> str:
    return secrets.token_hex(16)


def new_nonce() -> str:
    return secrets.token_hex(12)


def new_hmac_key() -> bytes:
    return os.urandom(32)


def monotonic_ns() -> int:
    return time.perf_counter_ns()


def digest_fd_range(
    fd: int, offset: int, length: int, chunk_size: int = 1 << 20
) -> bytes:
    """Hash ``[offset, offset+length)`` of an open descriptor via pread."""
    import os

    hasher = hashlib.blake2b(digest_size=DIGEST_SIZE)
    remaining = length
    position = offset
    while remaining > 0:
        chunk = os.pread(fd, min(chunk_size, remaining), position)
        if not chunk:
            raise ValueError(
                f"short read at offset {position}: wanted {min(chunk_size, remaining)}"
            )
        hasher.update(chunk)
        position += len(chunk)
        remaining -= len(chunk)
    return hasher.digest()


def iter_fd_chunks(
    fd: int, offset: int, length: int, chunk_size: int = 1 << 20
) -> Iterable[bytes]:
    import os

    remaining = length
    position = offset
    while remaining > 0:
        chunk = os.pread(fd, min(chunk_size, remaining), position)
        if not chunk:
            raise ValueError(f"short read at offset {position}")
        yield chunk
        position += len(chunk)
        remaining -= len(chunk)
