import os
import socket
import struct
import unittest

from memfd_snapshot_validator import memfd_core as core
from memfd_snapshot_validator.errors import SealBusyError


class MemfdCoreTests(unittest.TestCase):
    def test_seal_blocks_writes(self) -> None:
        fd = core.create_memfd("t", size=4096)
        try:
            core.write_all(fd, b"a" * 4096)
            seals = core.seal_snapshot(fd)
            self.assertTrue(seals & core.SEAL_WRITE)
            self.assertTrue(seals & core.SEAL_SEAL)
            self.assertTrue(core.assert_write_denied(fd))
        finally:
            core.close_fd(fd)

    def test_seal_busy_with_shared_mapping(self) -> None:
        fd = core.create_memfd("busy", size=4096)
        mapping = core.map_readonly(fd, 4096)
        try:
            with self.assertRaises(SealBusyError):
                core.seal_snapshot(fd)
        finally:
            mapping.close()
            core.close_fd(fd)

    def test_scm_rights_roundtrip_and_number_reuse(self) -> None:
        source = core.create_memfd("scm-src", size=16)
        core.write_all(source, b"0123456789abcdef")
        pair_a, pair_b = socket.socketpair(type=socket.SOCK_SEQPACKET)
        received_fd = None
        try:
            core.send_json_message(pair_a, {"hello": "world"}, fd=source)
            message, received_fd = core.recv_json_message(pair_b)
            self.assertEqual(message["hello"], "world")
            self.assertIsNotNone(received_fd)
            self.assertEqual(os.pread(received_fd, 8, 0), b"01234567")
            first_number = received_fd
            core.close_fd(received_fd)
            received_fd = None

            # A second handoff reuses the lowest free descriptor number.
            core.send_json_message(pair_a, {"second": True}, fd=source)
            _message, received_fd = core.recv_json_message(pair_b)
            self.assertEqual(received_fd, first_number)
            self.assertEqual(os.pread(received_fd, 16, 0), b"0123456789abcdef")
        finally:
            if received_fd is not None:
                core.close_fd(received_fd)
            core.close_fd(source)
            pair_a.close()
            pair_b.close()

    def test_identity_reports_memfd_link(self) -> None:
        fd = core.create_memfd("identity-check", size=1024)
        try:
            identity = core.memfd_identity(fd)
            self.assertEqual(identity.size, 1024)
            self.assertIn("/memfd:", identity.link)
        finally:
            core.close_fd(fd)

    def test_credential_helper(self) -> None:
        left, right = socket.socketpair()
        try:
            pid, uid, gid = core.peer_credentials(left)
            self.assertEqual(pid, os.getpid())
            self.assertEqual(uid, os.getuid())
            self.assertGreaterEqual(gid, 0)
        finally:
            left.close()
            right.close()


if __name__ == "__main__":
    unittest.main()
