"""On-image snapshot envelope.

Every sealed memfd carries a fixed-size authenticated header before its
payload.  The header binds the content to exactly one ``(tenant, key,
generation, snapshot_id)`` owner and a BLAKE2b payload digest, and is sealed
with an HMAC.  Because the identity lives *inside the mapped bytes*, a
reused descriptor number can never make a consumer interpret another
tenant's image as the requested snapshot: parsing the envelope reveals the
true owner and the binding check fails closed.

Layout (little-endian), ``HEADER_SIZE = 4096`` (one page, so the payload
starts at a page-aligned offset and can be mapped directly)::

    0   8   magic b"MFSNAP01"
    8   u16 format version (1)
    10  u16 header size (512)
    12  u32 flags
    16  u64 generation
    24  u64 payload length
    32  16  snapshot id (random capability)
    48  32  payload BLAKE2b-256 digest
    80  64  tenant id (UTF-8, NUL padded)
    144 64  cache key / session id (UTF-8, NUL padded)
    208 3856 reserved zero
    4064 32  HMAC-SHA256 over bytes [0, 4064)
    4096 ... payload (page aligned)
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from .errors import SnapshotIntegrityError
from .hashing import (
    DIGEST_SIZE,
    constant_time_equal,
    content_digest,
    digest_fd_range,
    hmac_digest,
)

MAGIC = b"MFSNAP01"
FORMAT_VERSION = 1
HAS_HEADER_PAGE = True
HEADER_SIZE = 4096
HMAC_SIZE = DIGEST_SIZE
HMAC_OFFSET = HEADER_SIZE - HMAC_SIZE  # 4064
TENANT_SLOT_OFFSET = 80
TENANT_SLOT_SIZE = 64
KEY_SLOT_OFFSET = 144
KEY_SLOT_SIZE = 64
SNAPSHOT_ID_OFFSET = 32
SNAPSHOT_ID_SIZE = 16
GENERATION_OFFSET = 16
PAYLOAD_LEN_OFFSET = 24
PAYLOAD_DIGEST_OFFSET = 48

_HEADER_CORE_LEN = HMAC_OFFSET


@dataclass(frozen=True)
class Envelope:
    tenant_id: str
    key: str
    generation: int
    snapshot_id: bytes
    payload_len: int
    payload_digest: bytes
    flags: int
    header_hmac: bytes

    @property
    def snapshot_id_hex(self) -> str:
        return self.snapshot_id.hex()

    @property
    def image_size(self) -> int:
        return HEADER_SIZE + self.payload_len


def _encode_slot(value: str, size: int, field: str) -> bytes:
    raw = value.encode("utf-8")
    if len(raw) > size:
        raise ValueError(f"{field} exceeds {size} UTF-8 bytes: {len(raw)}")
    if b"\x00" in raw:
        raise ValueError(f"{field} must not contain NUL bytes")
    return raw.ljust(size, b"\x00")


def _decode_slot(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8")


def build_header(
    *,
    tenant_id: str,
    key: str,
    generation: int,
    snapshot_id: bytes,
    payload_len: int,
    payload_digest: bytes,
    hmac_key: bytes,
    flags: int = 0,
) -> bytes:
    """Build and authenticate the 512-byte header."""
    if len(snapshot_id) != SNAPSHOT_ID_SIZE:
        raise ValueError("snapshot_id must be 16 bytes")
    if len(payload_digest) != DIGEST_SIZE:
        raise ValueError("payload_digest must be 32 bytes")
    if generation < 0 or payload_len < 0:
        raise ValueError("generation/payload_len must be non-negative")

    header = bytearray(HEADER_SIZE)
    header[0:8] = MAGIC
    struct.pack_into("<HHI", header, 8, FORMAT_VERSION, HEADER_SIZE, flags)
    struct.pack_into("<QQ", header, GENERATION_OFFSET, generation, payload_len)
    header[SNAPSHOT_ID_OFFSET : SNAPSHOT_ID_OFFSET + SNAPSHOT_ID_SIZE] = snapshot_id
    header[PAYLOAD_DIGEST_OFFSET : PAYLOAD_DIGEST_OFFSET + DIGEST_SIZE] = payload_digest
    header[TENANT_SLOT_OFFSET : TENANT_SLOT_OFFSET + TENANT_SLOT_SIZE] = (
        _encode_slot(tenant_id, TENANT_SLOT_SIZE, "tenant_id")
    )
    header[KEY_SLOT_OFFSET : KEY_SLOT_OFFSET + KEY_SLOT_SIZE] = _encode_slot(
        key, KEY_SLOT_SIZE, "key"
    )
    mac = hmac_digest(hmac_key, bytes(header[:_HEADER_CORE_LEN]))
    header[HMAC_OFFSET : HEADER_SIZE] = mac
    return bytes(header)


def parse_header(header: bytes, hmac_key: bytes) -> Envelope:
    """Parse and verify a header.  Raises ``SnapshotIntegrityError`` on any tamper."""
    if len(header) != HEADER_SIZE:
        raise SnapshotIntegrityError(
            f"header length {len(header)} != {HEADER_SIZE}"
        )
    if header[0:8] != MAGIC:
        raise SnapshotIntegrityError("bad snapshot magic")
    version, header_size, flags = struct.unpack_from("<HHI", header, 8)
    if version != FORMAT_VERSION or header_size != HEADER_SIZE:
        raise SnapshotIntegrityError(
            f"unsupported header version={version} size={header_size}"
        )
    expected_mac = hmac_digest(hmac_key, header[:_HEADER_CORE_LEN])
    actual_mac = header[HMAC_OFFSET:HEADER_SIZE]
    if not constant_time_equal(expected_mac, actual_mac):
        raise SnapshotIntegrityError("header HMAC verification failed")
    generation, payload_len = struct.unpack_from(
        "<QQ", header, GENERATION_OFFSET
    )
    snapshot_id = bytes(
        header[SNAPSHOT_ID_OFFSET : SNAPSHOT_ID_OFFSET + SNAPSHOT_ID_SIZE]
    )
    payload_digest = bytes(
        header[PAYLOAD_DIGEST_OFFSET : PAYLOAD_DIGEST_OFFSET + DIGEST_SIZE]
    )
    tenant_id = _decode_slot(
        header[TENANT_SLOT_OFFSET : TENANT_SLOT_OFFSET + TENANT_SLOT_SIZE]
    )
    key = _decode_slot(header[KEY_SLOT_OFFSET : KEY_SLOT_OFFSET + KEY_SLOT_SIZE])
    if not tenant_id or not key:
        raise SnapshotIntegrityError("header missing tenant/key identity")
    return Envelope(
        tenant_id=tenant_id,
        key=key,
        generation=generation,
        snapshot_id=snapshot_id,
        payload_len=payload_len,
        payload_digest=payload_digest,
        flags=flags,
        header_hmac=actual_mac,
    )


def build_image(
    *,
    tenant_id: str,
    key: str,
    generation: int,
    snapshot_id: bytes,
    payload: bytes,
    hmac_key: bytes,
    flags: int = 0,
) -> bytes:
    """Return the complete sealed-image bytes (header + payload)."""
    digest = content_digest(payload)
    header = build_header(
        tenant_id=tenant_id,
        key=key,
        generation=generation,
        snapshot_id=snapshot_id,
        payload_len=len(payload),
        payload_digest=digest,
        hmac_key=hmac_key,
        flags=flags,
    )
    return header + payload


def verify_image(image: bytes, hmac_key: bytes) -> Envelope:
    """Verify an in-memory complete image."""
    if len(image) < HEADER_SIZE:
        raise SnapshotIntegrityError("image shorter than header")
    envelope = parse_header(image[:HEADER_SIZE], hmac_key)
    payload = image[HEADER_SIZE:]
    if len(payload) != envelope.payload_len:
        raise SnapshotIntegrityError(
            f"payload length {len(payload)} != declared {envelope.payload_len}"
        )
    if not constant_time_equal(content_digest(payload), envelope.payload_digest):
        raise SnapshotIntegrityError("payload digest mismatch")
    return envelope


def verify_fd(fd: int, hmac_key: bytes) -> Envelope:
    """Verify the image reachable through an open descriptor via ``pread``.

    This is the receiver-side binding check used after ``SCM_RIGHTS``: it
    reads the authenticated envelope and recomputes the payload digest over
    the descriptor itself, so the caller never trusts the local FD number.
    """
    try:
        stat = os.fstat(fd)
    except OSError as exc:
        raise SnapshotIntegrityError(f"cannot fstat descriptor {fd}: {exc}") from exc
    header = os.pread(fd, HEADER_SIZE, 0)
    envelope = parse_header(header, hmac_key)
    expected_size = HEADER_SIZE + envelope.payload_len
    if stat.st_size != expected_size:
        raise SnapshotIntegrityError(
            f"descriptor size {stat.st_size} != envelope image size {expected_size}"
        )
    actual_digest = digest_fd_range(fd, HEADER_SIZE, envelope.payload_len)
    if not constant_time_equal(actual_digest, envelope.payload_digest):
        raise SnapshotIntegrityError("descriptor payload digest mismatch")
    return envelope


def read_payload_fd(fd: int, envelope: Envelope) -> bytes:
    return os.pread(fd, envelope.payload_len, HEADER_SIZE)
