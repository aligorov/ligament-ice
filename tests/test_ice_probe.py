from contextlib import redirect_stdout
import io
import struct
import unittest
from unittest.mock import patch

import ice_probe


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


if __name__ == "__main__":
    unittest.main()
