"""Authenticated SCM_RIGHTS snapshot handoff protocol.

A handoff message carries JSON metadata *and* exactly one sealed memfd FD in
the same ``sendmsg`` call.  The receiver never trusts the kernel-assigned
local FD number: it verifies the on-image envelope (HMAC + digest), the
HMAC ticket binding metadata to ``(tenant, key, generation, snapshot_id)``
and the seal state before exposing the snapshot.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

from . import memfd_core as core
from .envelope import Envelope, verify_fd
from .errors import (
    ProtocolError,
    SnapshotIntegrityError,
    TenantMismatchError,
)
from .hashing import constant_time_equal, hmac_hex, new_nonce

PROTOCOL_NAME = "memfd-sealed-snapshot-handoff/v1"


def canonical_ticket_payload(
    *,
    tenant_id: str,
    key: str,
    generation: int,
    snapshot_id_hex: str,
    nonce: str,
    expires_at_ms: int,
) -> bytes:
    return json.dumps(
        [tenant_id, key, generation, snapshot_id_hex, nonce, expires_at_ms],
        separators=(",", ":"),
    ).encode("utf-8")


def issue_ticket(
    hmac_key: bytes,
    *,
    tenant_id: str,
    key: str,
    generation: int,
    snapshot_id: bytes,
    ttl_s: float = 30.0,
    now_ms: int | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    now = int(time.time() * 1000) if now_ms is None else now_ms
    expires = now + int(ttl_s * 1000)
    ticket_nonce = nonce or new_nonce()
    sid_hex = snapshot_id.hex()
    payload = canonical_ticket_payload(
        tenant_id=tenant_id,
        key=key,
        generation=generation,
        snapshot_id_hex=sid_hex,
        nonce=ticket_nonce,
        expires_at_ms=expires,
    )
    return {
        "protocol": PROTOCOL_NAME,
        "tenant_id": tenant_id,
        "key": key,
        "generation": generation,
        "snapshot_id": sid_hex,
        "nonce": ticket_nonce,
        "issued_at_ms": now,
        "expires_at_ms": expires,
        "ticket": hmac_hex(hmac_key, payload),
    }


def verify_ticket(
    hmac_key: bytes, ticket: dict[str, Any], *, now_ms: int | None = None
) -> None:
    required = {
        "protocol",
        "tenant_id",
        "key",
        "generation",
        "snapshot_id",
        "nonce",
        "expires_at_ms",
        "ticket",
    }
    if not required.issubset(ticket):
        raise ProtocolError("handoff ticket missing fields")
    if ticket.get("protocol") != PROTOCOL_NAME:
        raise ProtocolError("unknown handoff protocol version")
    now = int(time.time() * 1000) if now_ms is None else now_ms
    if now > int(ticket["expires_at_ms"]):
        raise ProtocolError("handoff ticket expired")
    expected = hmac_hex(
        hmac_key,
        canonical_ticket_payload(
            tenant_id=str(ticket["tenant_id"]),
            key=str(ticket["key"]),
            generation=int(ticket["generation"]),
            snapshot_id_hex=str(ticket["snapshot_id"]),
            nonce=str(ticket["nonce"]),
            expires_at_ms=int(ticket["expires_at_ms"]),
        ),
    )
    if not constant_time_equal(expected.encode(), str(ticket["ticket"]).encode()):
        raise ProtocolError("handoff ticket HMAC mismatch")


@dataclass
class ReceivedSnapshot:
    """A validated descriptor received over SCM_RIGHTS."""

    fd: int
    envelope: Envelope
    ticket: dict[str, Any]
    seals: int

    @property
    def snapshot_id(self) -> bytes:
        return self.envelope.snapshot_id

    @property
    def snapshot_id_hex(self) -> str:
        return self.envelope.snapshot_id.hex()

    def payload(self) -> bytes:
        from .envelope import read_payload_fd

        return read_payload_fd(self.fd, self.envelope)

    def map_readonly(self):
        return core.map_readonly(self.fd, self.envelope.image_size)

    def close(self) -> None:
        core.close_fd(self.fd)


def validate_received(
    fd: int,
    ticket: dict[str, Any],
    hmac_key: bytes,
    *,
    expected_tenant: str | None = None,
    expected_key: str | None = None,
    expected_generation: int | None = None,
    now_ms: int | None = None,
) -> ReceivedSnapshot:
    """Full fail-closed binding validation for a received FD + ticket."""
    verify_ticket(hmac_key, ticket, now_ms=now_ms)
    try:
        envelope = verify_fd(fd, hmac_key)
    except SnapshotIntegrityError:
        core.close_fd(fd)
        raise
    seals = core.get_seals(fd)
    if not seals & core.SEAL_WRITE:
        core.close_fd(fd)
        raise SnapshotIntegrityError(
            f"received descriptor is not write-sealed (seals={seals:#x})"
        )
    if envelope.snapshot_id.hex() != ticket["snapshot_id"]:
        core.close_fd(fd)
        raise ProtocolError("ticket snapshot_id does not match image envelope")
    if envelope.tenant_id != ticket["tenant_id"]:
        core.close_fd(fd)
        raise TenantMismatchError("ticket tenant does not match image envelope")
    if envelope.key != ticket["key"]:
        core.close_fd(fd)
        raise ProtocolError("ticket key does not match image envelope")
    if envelope.generation != int(ticket["generation"]):
        core.close_fd(fd)
        raise ProtocolError("ticket generation does not match image envelope")
    if expected_tenant is not None and envelope.tenant_id != expected_tenant:
        core.close_fd(fd)
        raise TenantMismatchError(
            f"expected tenant {expected_tenant!r} but descriptor belongs to "
            f"{envelope.tenant_id!r} (fd number {fd} is not identity)"
        )
    if expected_key is not None and envelope.key != expected_key:
        core.close_fd(fd)
        raise TenantMismatchError(
            f"expected key {expected_key!r} but descriptor belongs to {envelope.key!r}"
        )
    if expected_generation is not None and envelope.generation != expected_generation:
        core.close_fd(fd)
        raise TenantMismatchError(
            f"expected generation {expected_generation} but descriptor is gen "
            f"{envelope.generation}"
        )
    return ReceivedSnapshot(fd=fd, envelope=envelope, ticket=ticket, seals=seals)


def receive_handoff(
    sock: Any,
    hmac_key: bytes,
    *,
    expected_tenant: str | None = None,
    expected_key: str | None = None,
    expected_generation: int | None = None,
) -> ReceivedSnapshot:
    message, fd = core.recv_json_message(sock)
    if fd is None:
        raise ProtocolError("handoff frame carried no SCM_RIGHTS descriptor")
    ticket = message.get("ticket") if isinstance(message, dict) else None
    if not isinstance(ticket, dict):
        core.close_fd(fd)
        raise ProtocolError("handoff frame missing ticket")
    return validate_received(
        fd,
        ticket,
        hmac_key,
        expected_tenant=expected_tenant,
        expected_key=expected_key,
        expected_generation=expected_generation,
    )


def send_handoff(
    sock: Any,
    fd: int,
    hmac_key: bytes,
    *,
    tenant_id: str,
    key: str,
    generation: int,
    snapshot_id: bytes,
    ttl_s: float = 30.0,
) -> dict[str, Any]:
    ticket = issue_ticket(
        hmac_key,
        tenant_id=tenant_id,
        key=key,
        generation=generation,
        snapshot_id=snapshot_id,
        ttl_s=ttl_s,
    )
    core.send_json_message(sock, {"type": "handoff", "ticket": ticket}, fd=fd)
    return ticket
