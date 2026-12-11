import os
import unittest

from memfd_snapshot_validator import memfd_core as core
from memfd_snapshot_validator.envelope import (
    HEADER_SIZE,
    build_image,
    parse_header,
    verify_fd,
    verify_image,
)
from memfd_snapshot_validator.errors import SnapshotIntegrityError
from memfd_snapshot_validator.hashing import new_snapshot_id


KEY = b"unit-test-hmac-key-0123456789"


class EnvelopeTests(unittest.TestCase):
    def test_header_is_one_page_and_roundtrips(self) -> None:
        sid = new_snapshot_id()
        image = build_image(
            tenant_id="tenant-a", key="session-1", generation=7,
            snapshot_id=sid, payload=b"payload" * 100, hmac_key=KEY,
        )
        self.assertEqual(len(image), HEADER_SIZE + 700)
        envelope = verify_image(image, KEY)
        self.assertEqual(envelope.tenant_id, "tenant-a")
        self.assertEqual(envelope.key, "session-1")
        self.assertEqual(envelope.generation, 7)
        self.assertEqual(envelope.snapshot_id, sid)
        self.assertEqual(envelope.payload_len, 700)

    def test_wrong_key_rejected(self) -> None:
        image = build_image(
            tenant_id="t", key="k", generation=1,
            snapshot_id=new_snapshot_id(), payload=b"x", hmac_key=KEY,
        )
        with self.assertRaises(SnapshotIntegrityError):
            verify_image(image, b"another-key")

    def test_tampered_payload_rejected(self) -> None:
        image = bytearray(build_image(
            tenant_id="t", key="k", generation=1,
            snapshot_id=new_snapshot_id(), payload=b"abcdefgh", hmac_key=KEY,
        ))
        image[HEADER_SIZE + 1] ^= 0xFF
        with self.assertRaises(SnapshotIntegrityError):
            verify_image(bytes(image), KEY)

    def test_tampered_header_rejected(self) -> None:
        image = bytearray(build_image(
            tenant_id="t", key="k", generation=1,
            snapshot_id=new_snapshot_id(), payload=b"abcdefgh", hmac_key=KEY,
        ))
        image[16] = 99  # generation field inside authenticated core
        with self.assertRaises(SnapshotIntegrityError):
            verify_image(bytes(image), KEY)

    def test_bad_magic_and_truncation(self) -> None:
        with self.assertRaises(SnapshotIntegrityError):
            parse_header(b"nope" + b"\x00" * (HEADER_SIZE - 4), KEY)
        with self.assertRaises(SnapshotIntegrityError):
            verify_image(b"short", KEY)

    def test_tenant_slot_length_limit(self) -> None:
        with self.assertRaises(ValueError):
            build_image(
                tenant_id="x" * 65, key="k", generation=1,
                snapshot_id=new_snapshot_id(), payload=b"", hmac_key=KEY,
            )

    def test_verify_fd_binds_real_descriptor(self) -> None:
        payload = bytes((i % 251) for i in range(5000))
        image = build_image(
            tenant_id="fd-tenant", key="fd-key", generation=3,
            snapshot_id=new_snapshot_id(), payload=payload, hmac_key=KEY,
        )
        fd = core.create_memfd("envelope-fd", size=len(image))
        try:
            core.write_all(fd, image)
            envelope = verify_fd(fd, KEY)
            self.assertEqual(envelope.tenant_id, "fd-tenant")
            self.assertEqual(envelope.generation, 3)
            self.assertEqual(os.fstat(fd).st_size, len(image))
            core.seal_snapshot(fd)
            self.assertTrue(core.assert_write_denied(fd))
        finally:
            core.close_fd(fd)


if __name__ == "__main__":
    unittest.main()
