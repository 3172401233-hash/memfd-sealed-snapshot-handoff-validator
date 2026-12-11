"""Subprocess worker roles for the real multi-process memfd handoff lab.

Run as ``python -m memfd_snapshot_validator.lab_worker --role ...``.  These
are independent OS processes (separate FD tables and address spaces) that
talk to :class:`memfd_snapshot_validator.process_lab.LabBroker` over an
``AF_UNIX`` ``SOCK_SEQPACKET`` socket and receive sealed memfd descriptors
via ``SCM_RIGHTS``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import traceback
from pathlib import Path
from typing import Any

from . import memfd_core as core
from .envelope import build_image, verify_fd
from .handoff import validate_received
from .hashing import new_snapshot_id


def _marker(tenant_id: str, key: str, generation: int) -> bytes:
    return f"{tenant_id}/{key}/g{generation}/".encode("utf-8")


def _payload(tenant_id: str, key: str, generation: int, size: int) -> bytes:
    marker = _marker(tenant_id, key, generation)
    return (marker * (size // len(marker) + 1))[:size]


def _write_result(path: str | None, result: dict[str, Any]) -> None:
    text = json.dumps(result, ensure_ascii=False, indent=2, default=str)
    if path:
        Path(path).write_text(text, encoding="utf-8")
    else:
        print(text)


def _connect(broker_path: str):
    for _ in range(50):
        try:
            return core.connect_unix(broker_path, seqpacket=True)
        except OSError:
            time.sleep(0.05)
    raise ConnectionError(f"cannot connect to broker {broker_path}")


def _role_publish(args: argparse.Namespace, key: bytes) -> dict[str, Any]:
    payload = _payload(args.tenant, args.key, args.generation, args.payload_size)
    snapshot_id = bytes.fromhex(args.snapshot_id_hex) if args.snapshot_id_hex else new_snapshot_id()
    image = build_image(
        tenant_id=args.tenant, key=args.key, generation=args.generation,
        snapshot_id=snapshot_id, payload=payload, hmac_key=key,
    )
    fd = core.create_memfd(
        f"lab-{args.tenant}-{args.key}-g{args.generation}", size=len(image)
    )
    try:
        core.write_all(fd, image, 0)
        envelope = verify_fd(fd, key)
        seals = core.seal_snapshot(fd)
        write_denied = core.assert_write_denied(fd)
        sock = _connect(args.broker)
        try:
            message = {
                "type": "publish",
                "tenant": args.tenant,
                "key": args.key,
                "generation": args.generation,
                "payload_len": len(payload),
                "snapshot_id": snapshot_id.hex(),
                "digest": envelope.payload_digest.hex(),
            }
            core.send_json_message(sock, message, fd=fd)
            ack, _ = core.recv_json_message(sock)
        finally:
            sock.close()
        return {
            "ok": bool(ack.get("ok")) and write_denied,
            "role": "producer",
            "pid": os.getpid(),
            "snapshot_id": snapshot_id.hex(),
            "local_fd": fd,
            "seals": seals,
            "write_denied_after_seal": write_denied,
            "payload_len": len(payload),
            "ack": ack,
        }
    finally:
        core.close_fd(fd)


def _subscribe_and_receive(sock, key: bytes, tenant: str, key_name: str,
                           generation: int | None = None,
                           watch: bool = False) -> Any:
    core.send_json_message(sock, {
        "type": "subscribe",
        "tenant": tenant,
        "key": key_name,
        "holder": f"worker-{os.getpid()}",
        "watch": watch,
    })
    message, fd = core.recv_json_message(sock)
    if message.get("type") != "handoff" or fd is None:
        raise ProtocolErrorLab(f"expected handoff, got {message!r}")
    ticket = message["ticket"]
    received = validate_received(
        fd, ticket, key,
        expected_tenant=tenant, expected_key=key_name,
        expected_generation=generation,
    )
    return received


class ProtocolErrorLab(RuntimeError):
    pass


def _role_consume(args: argparse.Namespace, key: bytes) -> dict[str, Any]:
    sock = _connect(args.broker)
    try:
        received = _subscribe_and_receive(
            sock, key, args.tenant, args.key, args.generation
        )
        fd_number = received.fd
        payload = received.payload()
        marker = _marker(args.tenant, args.key, args.generation)
        marker_ok = payload[: len(marker)] == marker
        length_ok = len(payload) == args.payload_size
        result = {
            "ok": marker_ok and length_ok,
            "role": "consumer",
            "pid": os.getpid(),
            "fd_number": fd_number,
            "snapshot_id": received.snapshot_id_hex,
            "envelope_tenant": received.envelope.tenant_id,
            "envelope_key": received.envelope.key,
            "envelope_generation": received.envelope.generation,
            "seals": received.seals,
            "bytes_read": len(payload),
            "marker_ok": marker_ok,
            "length_ok": length_ok,
            "prefix": payload[: len(marker)].decode("utf-8", "replace"),
        }
        received.close()
        return result
    finally:
        sock.close()


def _role_reuse_drill(args: argparse.Namespace, key: bytes) -> dict[str, Any]:
    """Receive tenant A then B on one connection; force FD-number reuse."""
    sock = _connect(args.broker)
    try:
        recv_a = _subscribe_and_receive(sock, key, "reuse-a", "reuse", 1)
        number_a = recv_a.fd
        env_a = recv_a.envelope
        payload_a_ok = recv_a.payload().startswith(_marker("reuse-a", "reuse", 1))
        ticket_a = recv_a.ticket
        recv_a.close()  # releases local number_a

        recv_b = _subscribe_and_receive(sock, key, "reuse-b", "reuse", 1)
        number_b = recv_b.fd
        env_b = recv_b.envelope
        payload_b_ok = recv_b.payload().startswith(_marker("reuse-b", "reuse", 1))
        reused = number_a == number_b

        # Naive number-keyed lookup for tenant A now resolves the reused
        # number, which names tenant B's descriptor.
        alias_envelope = verify_fd(number_a, key)
        naive_alias_tenant = alias_envelope.tenant_id
        cross_tenant = naive_alias_tenant != "reuse-a"

        # Safe validation of the stale A ticket against the reused number
        # must fail closed (and closes the alias descriptor).
        safe_rejected = False
        safe_error = ""
        try:
            validate_received(number_a, ticket_a, key, expected_tenant="reuse-a")
        except Exception as exc:  # noqa: BLE001 - expected fail-closed
            safe_rejected = True
            safe_error = f"{type(exc).__name__}: {exc}"
        recv_b.fd = -1  # its fd was closed by the fail-closed validation
        return {
            "ok": reused and cross_tenant and safe_rejected
            and payload_a_ok and payload_b_ok,
            "role": "reuse-drill",
            "pid": os.getpid(),
            "number_a": number_a,
            "number_b": number_b,
            "reused": reused,
            "envelope_a_tenant": env_a.tenant_id,
            "envelope_b_tenant": env_b.tenant_id,
            "naive_alias_tenant": naive_alias_tenant,
            "cross_tenant": cross_tenant,
            "safe_rejected": safe_rejected,
            "safe_error": safe_error,
            "payload_a_ok": payload_a_ok,
            "payload_b_ok": payload_b_ok,
        }
    finally:
        sock.close()


def _role_recover_seed(args: argparse.Namespace, key: bytes) -> dict[str, Any]:
    sock = _connect(args.broker)
    try:
        received = _subscribe_and_receive(
            sock, key, args.tenant, args.key, args.generation
        )
        manifest = {
            "tenant": args.tenant,
            "key": args.key,
            "generation": args.generation,
            "snapshot_id": received.snapshot_id_hex,
            "naive_fd_number": received.fd,
            "digest": received.envelope.payload_digest.hex(),
            "pid": os.getpid(),
        }
        if args.manifest:
            Path(args.manifest).write_text(
                json.dumps(manifest, indent=2), encoding="utf-8"
            )
        result = {"ok": True, "role": "recover-seed", "manifest": manifest}
        received.close()
        return result
    finally:
        sock.close()


def _read_manifest(args: argparse.Namespace) -> dict[str, Any]:
    if not args.manifest:
        raise ProtocolErrorLab("--manifest is required")
    return json.loads(Path(args.manifest).read_text(encoding="utf-8"))


def _role_recover_safe(args: argparse.Namespace, key: bytes) -> dict[str, Any]:
    manifest = _read_manifest(args)
    sock = _connect(args.broker)
    try:
        core.send_json_message(sock, {
            "type": "reacquire",
            "tenant": manifest["tenant"],
            "key": manifest["key"],
            "snapshot_id": manifest["snapshot_id"],
            "holder": f"recovered-{os.getpid()}",
        })
        message, fd = core.recv_json_message(sock)
        if message.get("type") != "handoff" or fd is None:
            raise ProtocolErrorLab(f"expected handoff, got {message!r}")
        received = validate_received(
            fd, message["ticket"], key,
            expected_tenant=manifest["tenant"], expected_key=manifest["key"],
            expected_generation=manifest["generation"],
        )
        payload = received.payload()
        marker = _marker(manifest["tenant"], manifest["key"],
                          manifest["generation"])
        ok = payload.startswith(marker) and received.snapshot_id_hex == manifest["snapshot_id"]
        result = {
            "ok": ok,
            "role": "recover-safe",
            "pid": os.getpid(),
            "fresh_fd_number": received.fd,
            "snapshot_id": received.snapshot_id_hex,
            "marker_ok": payload.startswith(marker),
            "uses_capability_not_number": True,
        }
        received.close()
        return result
    finally:
        sock.close()


def _role_recover_naive(args: argparse.Namespace, key: bytes) -> dict[str, Any]:
    manifest = _read_manifest(args)
    number = int(manifest["naive_fd_number"])
    errno = None
    try:
        os.fstat(number)
        still_open = True
    except OSError as exc:
        errno = exc.errno
        still_open = False
    return {
        "ok": not still_open and errno == 9,
        "role": "recover-naive",
        "pid": os.getpid(),
        "persisted_fd_number": number,
        "fstat_errno": errno,
        "fd_still_open": still_open,
        "conclusion": "bare FD numbers do not survive process exit (EBADF)",
    }


def _role_naive_reuse_restart(args: argparse.Namespace, key: bytes) -> dict[str, Any]:
    """Fresh recovered process: persisted number 4 is reused by tenant B."""
    persisted = args.persisted_fd
    sock = _connect(args.broker)  # typically FD 3
    try:
        received = _subscribe_and_receive(
            sock, key, args.query_tenant, args.query_key, 1
        )
        received_fd = received.fd
        safe_ok = received.payload().startswith(
            _marker(args.query_tenant, args.query_key, 1)
        )
        # The naive recovered consumer resolves its persisted number for the
        # OLD tenant; in this fresh process that number now names the new
        # tenant-B descriptor delivered above.
        envelope = verify_fd(persisted, key)
        cross_tenant = envelope.tenant_id != args.expected_old_tenant
        result = {
            "ok": received_fd == persisted and cross_tenant and safe_ok,
            "role": "naive-reuse-after-restart",
            "pid": os.getpid(),
            "broker_socket_fd": sock.fileno(),
            "persisted_fd": persisted,
            "received_fd": received_fd,
            "number_reused": received_fd == persisted,
            "naive_expected_tenant": args.expected_old_tenant,
            "naive_resolved_tenant": envelope.tenant_id,
            "naive_resolved_generation": envelope.generation,
            "cross_tenant": cross_tenant,
            "safe_binding_ok": safe_ok,
        }
        received.close()
        return result
    finally:
        sock.close()


def _role_watch(args: argparse.Namespace, key: bytes) -> dict[str, Any]:
    sock = _connect(args.broker)
    try:
        received = _subscribe_and_receive(
            sock, key, args.tenant, args.key, args.generation, watch=True
        )
        initial = received.envelope.generation
        received.close()
        if args.ready_file:
            Path(args.ready_file).write_text(
                json.dumps({"ready": True, "pid": os.getpid()}), encoding="utf-8"
            )
        message, _fd = core.recv_json_message(sock)
        recv_ns = time.perf_counter_ns()
        if message.get("type") != "invalidate":
            raise ProtocolErrorLab(f"expected invalidate, got {message!r}")
        sent_ns = int(message["sent_perf_ns"])
        propagation_ms = (recv_ns - sent_ns) / 1_000_000.0
        return {
            "ok": propagation_ms <= 1000.0 and message.get("generation") == initial,
            "role": "watch",
            "pid": os.getpid(),
            "initial_generation": initial,
            "invalidate_generation": message.get("generation"),
            "propagation_ms": round(propagation_ms, 4),
            "sent_perf_ns": sent_ns,
            "recv_perf_ns": recv_ns,
        }
    finally:
        sock.close()


ROLES = {
    "publish": _role_publish,
    "consume": _role_consume,
    "reuse-drill": _role_reuse_drill,
    "recover-seed": _role_recover_seed,
    "recover-safe": _role_recover_safe,
    "recover-naive": _role_recover_naive,
    "naive-reuse-restart": _role_naive_reuse_restart,
    "watch": _role_watch,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="memfd_snapshot_validator.lab_worker")
    parser.add_argument("--broker", required=True)
    parser.add_argument("--key-hex", required=True)
    parser.add_argument("--role", required=True, choices=sorted(ROLES))
    parser.add_argument("--result-file")
    parser.add_argument("--ready-file")
    parser.add_argument("--manifest")
    parser.add_argument("--tenant", default="lab-tenant")
    parser.add_argument("--key", default="cfg")
    parser.add_argument("--generation", type=int, default=1)
    parser.add_argument("--payload-size", type=int, default=65536)
    parser.add_argument("--snapshot-id-hex")
    parser.add_argument("--persisted-fd", type=int, default=4)
    parser.add_argument("--query-tenant", default="restart-b")
    parser.add_argument("--query-key", default="reuse")
    parser.add_argument("--expected-old-tenant", default="restart-a")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    key = bytes.fromhex(args.key_hex)
    try:
        result = ROLES[args.role](args, key)
    except Exception as exc:  # noqa: BLE001 - report every worker failure
        result = {
            "ok": False,
            "role": args.role,
            "pid": os.getpid(),
            "error": f"{type(exc).__name__}: {exc}",
            "traceback": traceback.format_exc(),
        }
    _write_result(args.result_file, result)
    return 0 if result.get("ok") else 2


if __name__ == "__main__":
    sys.exit(main())
