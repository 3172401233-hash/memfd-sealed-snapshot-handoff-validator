"""Thin, explicit wrappers around memfd sealing and SCM_RIGHTS handoff.

Only the Python standard library is used.  The module intentionally keeps
descriptor ownership explicit: every received FD is a fresh local number
that must be validated and closed by its owner; raw numbers are never used
as cache identity.
"""

from __future__ import annotations

import fcntl
import mmap
import os
import socket
import struct
from dataclasses import dataclass
from typing import Any

from .envelope import HEADER_SIZE
from .errors import ProtocolError, SealBusyError, SealError

MFD_CLOEXEC = getattr(os, "MFD_CLOEXEC", 0x0001)
MFD_ALLOW_SEALING = getattr(os, "MFD_ALLOW_SEALING", 0x0002)

SEAL_SEAL = fcntl.F_SEAL_SEAL
SEAL_SHRINK = fcntl.F_SEAL_SHRINK
SEAL_GROW = fcntl.F_SEAL_GROW
SEAL_WRITE = fcntl.F_SEAL_WRITE
SEAL_FUTURE_WRITE = fcntl.F_SEAL_FUTURE_WRITE

SCM_RIGHTS = socket.SCM_RIGHTS


def create_memfd(
    name: str = "memfd-snapshot",
    size: int | None = None,
    flags: int = MFD_ALLOW_SEALING | MFD_CLOEXEC,
) -> int:
    fd = os.memfd_create(name, flags)
    if size is not None:
        os.ftruncate(fd, size)
    return fd


def write_all(fd: int, data: bytes, offset: int = 0) -> None:
    view = memoryview(data)
    position = offset
    written_total = 0
    while written_total < len(view):
        written = os.pwrite(fd, view[written_total:], position)
        if written <= 0:
            raise OSError("short pwrite")
        written_total += written
        position += written


def get_seals(fd: int) -> int:
    return int(fcntl.fcntl(fd, fcntl.F_GET_SEALS))


def add_seals(fd: int, seals: int) -> int:
    try:
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
    except OSError as exc:
        if exc.errno == 16:  # EBUSY: a shared mapping still exists
            raise SealBusyError(
                "F_SEAL_WRITE refused with EBUSY: a mapping of the memfd is still "
                "present; all writable and shared mappings must be unmapped before "
                "sealing"
            ) from exc
        raise SealError(f"F_ADD_SEALS {seals:#x} failed: {exc}") from exc
    return get_seals(fd)


def seal_snapshot(fd: int) -> int:
    """Apply the content seal then the seal-of-seals.

    ``F_SEAL_WRITE`` makes every later write (pwrite/write/mmap write) fail
    with EPERM; adding ``F_SEAL_SEAL`` prevents any future seal change.  On
    this kernel even a read-only ``MAP_SHARED`` mapping makes the first call
    fail with EBUSY, so callers must unmap everything before invoking this.
    """
    seals = add_seals(fd, SEAL_WRITE)
    if not seals & SEAL_WRITE:
        raise SealError(f"F_SEAL_WRITE not present after sealing: {seals:#x}")
    seals = add_seals(fd, SEAL_SEAL)
    if not seals & SEAL_SEAL:
        raise SealError(f"F_SEAL_SEAL not present after sealing: {seals:#x}")
    return seals


def assert_write_denied(fd: int) -> bool:
    """Best-effort kernel enforcement probe; returns True if write was denied."""
    try:
        os.pwrite(fd, b"\x00", 0)
    except OSError as exc:
        return exc.errno in (1, 13)  # EPERM
    return False


@dataclass(frozen=True)
class MemfdIdentity:
    st_dev: int
    st_ino: int
    size: int
    seals: int
    link: str


def memfd_identity(fd: int) -> MemfdIdentity:
    stat = os.fstat(fd)
    try:
        link = os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        link = ""
    return MemfdIdentity(
        st_dev=stat.st_dev,
        st_ino=stat.st_ino,
        size=stat.st_size,
        seals=get_seals(fd),
        link=link,
    )


def map_readonly(fd: int, length: int = 0) -> mmap.mmap:
    if length <= 0:
        length = os.fstat(fd).st_size
    return mmap.mmap(fd, length, access=mmap.ACCESS_READ)


def map_payload_readonly(fd: int, payload_len: int,
                         header_size: int = 4096) -> mmap.mmap:
    """Map only the page-aligned payload region (offset ``header_size``)."""
    return mmap.mmap(
        fd, payload_len, access=mmap.ACCESS_READ, offset=header_size
    )


def map_writable(fd: int, length: int = 0) -> mmap.mmap:
    if length <= 0:
        length = os.fstat(fd).st_size
    return mmap.mmap(fd, length, access=mmap.ACCESS_WRITE)


def close_fd(fd: int | None) -> None:
    if fd is None:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def send_fd_message(sock: socket.socket, payload: bytes, fd: int) -> None:
    """Send one datagram/stream message carrying ``payload`` and one FD."""
    anc = struct.pack("i", fd)
    sock.sendmsg(
        [payload],
        [(socket.SOL_SOCKET, SCM_RIGHTS, anc)],
    )


def _extract_rights(ancillary: list[tuple[int, int, bytes]]) -> list[int]:
    fds: list[int] = []
    for level, ctype, data in ancillary:
        if level == socket.SOL_SOCKET and ctype == SCM_RIGHTS:
            for index in range(0, len(data) - len(data) % 4, 4):
                fds.append(struct.unpack("i", data[index : index + 4])[0])
    return fds


def recv_fd_message(
    sock: socket.socket, buffer_size: int = 1 << 20, anc_size: int = 1024
) -> tuple[bytes, int | None]:
    """Receive one message and extract its single SCM_RIGHTS descriptor."""
    try:
        message, ancillary, _flags, _addr = sock.recvmsg(buffer_size, anc_size)
    except OSError as exc:
        raise ProtocolError(f"recvmsg failed: {exc}") from exc
    fds = _extract_rights(ancillary)
    if len(fds) > 1:
        for extra in fds[1:]:
            close_fd(extra)
    return message, fds[0] if fds else None


def send_json_message(
    sock: socket.socket, obj: dict[str, Any], fd: int | None = None
) -> None:
    import json

    payload = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(payload) > 1 << 20:
        raise ProtocolError("control frame exceeds 1 MiB")
    if fd is None:
        sock.sendmsg([payload])
    else:
        send_fd_message(sock, payload, fd)


def recv_json_message(
    sock: socket.socket, max_frame: int = 1 << 20
) -> tuple[dict[str, Any], int | None]:
    import json

    message, fd = recv_fd_message(sock, buffer_size=max_frame + 64)
    if not message:
        raise ProtocolError("empty control message (peer closed)")
    if len(message) > max_frame:
        raise ProtocolError(f"control frame {len(message)} exceeds {max_frame}")
    try:
        obj = json.loads(message.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        if fd is not None:
            close_fd(fd)
        raise ProtocolError(f"invalid JSON control frame: {exc}") from exc
    if not isinstance(obj, dict):
        if fd is not None:
            close_fd(fd)
        raise ProtocolError("control frame is not a JSON object")
    return obj, fd


def connect_unix(path: str, seqpacket: bool = True) -> socket.socket:
    kind = socket.SOCK_SEQPACKET if seqpacket else socket.SOCK_STREAM
    sock = socket.socket(socket.AF_UNIX, kind)
    sock.connect(path)
    return sock


def listen_unix(path: str, seqpacket: bool = True, backlog: int = 16) -> socket.socket:
    kind = socket.SOCK_SEQPACKET if seqpacket else socket.SOCK_STREAM
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    sock = socket.socket(socket.AF_UNIX, kind)
    sock.bind(path)
    sock.listen(backlog)
    return sock


def peer_credentials(sock: socket.socket) -> tuple[int, int, int]:
    """Return ``(pid, uid, gid)`` of the peer via SO_PEERCRED (Linux)."""
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    except OSError:
        return (-1, -1, -1)
    pid, uid, gid = struct.unpack("iii", raw[:12])
    return pid, uid, gid
