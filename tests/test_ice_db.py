from contextlib import closing
import hashlib
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from ice_db import configure, load


class IceDatabaseTest(unittest.TestCase):
    def test_settings_and_coturn_key_rotate_together(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.sqlite3"
            domain = "ice.example.test"
            email = "admin@example.test"
            external_ip = "203.0.113.10/10.0.0.10"
            configure(path, domain, email, external_ip, "initial", "initial-fixture-only")
            password = "replacement-fixture-only"
            configure(path, domain, email, external_ip, "rotated", password)

            self.assertEqual(load(path), (domain, email, external_ip))
            self.assertEqual(path.stat().st_mode & 0o777, 0o640)
            self.assertNotIn(password.encode(), path.read_bytes())
            with closing(sqlite3.connect(path)) as db:
                users = db.execute("SELECT realm, name, hmackey FROM turnusers_lt").fetchall()
            key = hashlib.md5(f"rotated:{domain}:{password}".encode(), usedforsecurity=False).hexdigest()
            self.assertEqual(users, [(domain, "rotated", key)])

    def test_missing_or_incomplete_settings_fail_closed(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.sqlite3"
            with self.assertRaises(sqlite3.OperationalError):
                load(path)
            self.assertFalse(path.exists())
            with self.assertRaises(ValueError):
                configure(path, "ice.example.test", "admin@example.test", "", "initial", "")
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
