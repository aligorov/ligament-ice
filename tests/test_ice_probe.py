from contextlib import redirect_stdout
import io
import struct
import time
import unittest
from unittest.mock import patch

import ice_probe
from ice_db import ProbeIdentity


class IceProbeTest(unittest.TestCase):
    @patch("sys.argv", ["ice_probe.py", "127.0.0.1"])
    @patch("ice_probe.probe", side_effect=TimeoutError)
    def test_missing_service_reports_failure(self, probe):
        with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as result:
            ice_probe.main()
        self.assertEqual(result.exception.code, 1)
        self.assertEqual(probe.call_count, 4)

    def test_successful_stun_binding_has_matching_transaction_and_address(self):
        transaction = b"turn-fixture"
        address = struct.pack("!BBH4s", 0, 1, 3478, b"\xcb\x00\x71\x0a")
        attribute = struct.pack("!HH", 0x0020, len(address)) + address
        response = ice_probe.HEADER.pack(0x0101, len(attribute), ice_probe.COOKIE, transaction) + attribute
        ice_probe.validate_response(response, transaction)
        with self.assertRaises(ValueError):
            ice_probe.validate_response(response, b"another-test")

    def test_signed_response_integrity_and_tampering(self):
        identity = ProbeIdentity("fixture", "ice.example.test", b"a" * 16)
        response, transaction = ice_probe.message(0x0103, [(0x000D, struct.pack("!I", 60))], identity)
        _, values = ice_probe.attributes(response, transaction)
        ice_probe.check_integrity(response, values, identity)
        changed = bytearray(response)
        changed[27] ^= 1
        _, values = ice_probe.attributes(bytes(changed), transaction)
        with self.assertRaisesRegex(ValueError, "MESSAGE-INTEGRITY"):
            ice_probe.check_integrity(bytes(changed), values, identity)
        with self.assertRaisesRegex(ValueError, "MESSAGE-INTEGRITY"):
            ice_probe.check_integrity(response, [], identity)

    def test_deadline_is_global_and_bounded(self):
        self.assertLessEqual(ice_probe.remaining(time.monotonic() + 100), ice_probe.TIMEOUT)
        with self.assertRaises(TimeoutError):
            ice_probe.remaining(time.monotonic() - 1)


if __name__ == "__main__":
    unittest.main()
