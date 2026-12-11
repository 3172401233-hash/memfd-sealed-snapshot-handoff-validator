import socket
import unittest

from memfd_snapshot_validator import memfd_core as core
from memfd_snapshot_validator.errors import (
    ProtocolError,
    TenantMismatchError,
)
from memfd_snapshot_validator.handoff import (
    issue_ticket,
    receive_handoff,
    send_handoff,
    validate_received,
    verify_ticket,
)
from memfd_snapshot_validator.hashing import new_hmac_key, new_snapshot_id


class HandoffProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = new_hmac_key()
        self.fd = core.create_memfd("handoff-test", size=4096)
        core.write_all(self.fd, b"h" * 4096)
        core.seal_snapshot(self.fd)

    def tearDown(self) -> None:
        core.close_fd(self.fd)

    def _image_ticket(self, tenant="t-a", key="k", gen=1, sid=None):
        sid = sid or new_snapshot_id()
        # Build a real envelope image in a fresh memfd so binding validates.
        from memfd_snapshot_validator.envelope import build_image

        image = build_image(
            tenant_id=tenant, key=key, generation=gen, snapshot_id=sid,
            payload=b"payload-bytes", hmac_key=self.key,
        )
        img_fd = core.create_memfd("handoff-img", size=len(image))
        core.write_all(img_fd, image)
        core.seal_snapshot(img_fd)
        self.addCleanup(core.close_fd, img_fd)
        return img_fd, sid

    def test_send_receive_happy_path(self) -> None:
        img_fd, sid = self._image_ticket()
        left, right = socket.socketpair(type=socket.SOCK_SEQPACKET)
        received = None
        try:
            send_handoff(left, img_fd, self.key, tenant_id="t-a", key="k",
                         generation=1, snapshot_id=sid)
            received = receive_handoff(right, self.key, expected_tenant="t-a",
                                       expected_key="k", expected_generation=1)
            self.assertEqual(received.envelope.snapshot_id, sid)
            self.assertEqual(received.payload(), b"payload-bytes")
            self.assertTrue(received.seals & core.SEAL_WRITE)
        finally:
            if received is not None:
                received.close()
            left.close()
            right.close()

    def test_wrong_expected_tenant_fails_closed(self) -> None:
        img_fd, sid = self._image_ticket(tenant="t-b")
        left, right = socket.socketpair(type=socket.SOCK_SEQPACKET)
        try:
            send_handoff(left, img_fd, self.key, tenant_id="t-b", key="k",
                         generation=1, snapshot_id=sid)
            with self.assertRaises(TenantMismatchError):
                receive_handoff(right, self.key, expected_tenant="t-a")
        finally:
            left.close()
            right.close()

    def test_ticket_tamper_and_expiry(self) -> None:
        ticket = issue_ticket(self.key, tenant_id="t", key="k", generation=1,
                              snapshot_id=new_snapshot_id(), ttl_s=10)
        verify_ticket(self.key, ticket)
        tampered = dict(ticket)
        tampered["tenant_id"] = "other"
        with self.assertRaises(ProtocolError):
            verify_ticket(self.key, tampered)
        expired = issue_ticket(self.key, tenant_id="t", key="k", generation=1,
                               snapshot_id=new_snapshot_id(), ttl_s=0.001,
                               now_ms=1_000_000)
        with self.assertRaises(ProtocolError):
            verify_ticket(self.key, expired, now_ms=1_000_000 + 10_000)

    def test_frame_without_fd_rejected(self) -> None:
        left, right = socket.socketpair(type=socket.SOCK_SEQPACKET)
        try:
            core.send_json_message(left, {"type": "handoff", "ticket": {}})
            with self.assertRaises(ProtocolError):
                receive_handoff(right, self.key)
        finally:
            left.close()
            right.close()

    def test_validate_received_rejects_unsealed_fd(self) -> None:
        unsealed = core.create_memfd("unsealed", size=64)
        core.write_all(unsealed, b"x" * 64)
        sid = new_snapshot_id()
        ticket = issue_ticket(self.key, tenant_id="t", key="k", generation=1,
                              snapshot_id=sid)
        try:
            with self.assertRaises(Exception):
                validate_received(unsealed, ticket, self.key)
        finally:
            core.close_fd(unsealed)


if __name__ == "__main__":
    unittest.main()
