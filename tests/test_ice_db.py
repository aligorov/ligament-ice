from contextlib import closing, redirect_stdout
import hashlib
from io import StringIO
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from ice_db import DEFAULTS, SCHEMA, configure, load, load_runtime, main, probe_identity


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

    def test_rest_rotation_removes_static_credentials_and_keeps_secret_out_of_runtime(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.sqlite3"
            args = (path, "ice.example.test", "admin@example.test", "", "fixture")
            configure(*args, "static-fixture-only")
            secret = "rest-fixture-only-" * 4
            configure(*args, secret, auth_mode="rest", tls_port=5349, user_quota=64)
            settings = load_runtime(path)
            self.assertEqual((settings.auth_mode, settings.tls_port, settings.user_quota), ("rest", 5349, 64))
            self.assertNotIn(secret, repr(settings))
            result = subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / "ice_db.py"),
                                     "coturn", str(path)], capture_output=True, text=True, check=True)
            self.assertNotIn(secret, result.stdout + result.stderr)
            self.assertEqual(result.stdout.split(), ["ice.example.test", "-", "rest", "64", "1024",
                                                    "1000000", "125000000", "5349", "3478"])
            identity = probe_identity(path, now=1000)
            self.assertEqual(identity.username, "1060:ice-health")
            self.assertEqual(len(identity.key), 16)
            self.assertNotIn(identity.key.hex(), repr(identity))
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM turnusers_lt").fetchone()[0], 0)
                self.assertEqual(db.execute("SELECT value FROM turn_secret").fetchall(), [(secret,)])
            replacement = "replacement-rest-secret-" * 3
            configure(*args, replacement, auth_mode="rest")
            self.assertNotEqual(identity.key, probe_identity(path, now=1000).key)
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT value FROM turn_secret").fetchall(), [(replacement,)])
            configure(*args, "new-static-fixture-only")
            self.assertEqual(load_runtime(path).auth_mode, "static")
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM turn_secret").fetchone()[0], 0)

    def test_legacy_database_loads_read_only_and_migrates_on_configure(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "legacy.sqlite3"
            with closing(sqlite3.connect(path)) as db, db:
                db.executescript(SCHEMA)
                db.execute("INSERT INTO ice_config VALUES (1, ?, ?, ?, ?)",
                           ("ice.example.test", "admin@example.test", "", "fixture"))
                db.execute("INSERT INTO turnusers_lt VALUES (?, ?, ?)", ("ice.example.test", "fixture", "a" * 32))
            before = path.read_bytes()
            self.assertEqual(load_runtime(path).total_quota, DEFAULTS["total_quota"])
            self.assertEqual(path.read_bytes(), before)
            configure(path, "ice.example.test", "admin@example.test", "", "fixture", "rest-migration-fixture-only-123456", auth_mode="rest")
            self.assertEqual(load_runtime(path).auth_mode, "rest")

    def test_core_connection_displays_rest_fields_and_hides_secret_by_default(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.sqlite3"
            secret = "rest-fixture-only-" * 4
            configure(path, "ice.example.test", "admin@example.test", "", "fixture", secret,
                      auth_mode="rest", turn_port=3479, tls_port=5349)
            before = path.read_bytes()
            command = [sys.executable, str(Path(__file__).resolve().parents[1] / "ice_db.py"),
                       "core", str(path)]
            result = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout.splitlines(), [
                "Адрес ICE: ice.example.test", "Режим: TURN REST", "Порт TURN: 3479",
                "Порт TLS: 5349", "Общий секрет: скрыт (параметр --show-secret)",
            ])
            self.assertNotIn(secret, result.stdout + result.stderr)

            result = subprocess.run(command + ["--show-secret"], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("интерактивный терминал", result.stderr)
            self.assertNotIn(secret, result.stdout + result.stderr)

            output = StringIO()
            with patch.object(sys, "argv", command[1:] + ["--show-secret"]), \
                    patch("sys.stdin.isatty", return_value=True), redirect_stdout(output), \
                    patch.object(output, "isatty", return_value=True):
                main()
            self.assertIn(f"Общий секрет: {secret}\n", output.getvalue())
            self.assertEqual(path.read_bytes(), before)

    def test_core_connection_static_never_exports_password_or_long_term_key(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.sqlite3"
            domain = "ice.example.test"
            username = "fixture"
            password = "static-fixture-only"
            configure(path, domain, "admin@example.test", "", username, password)
            before = path.read_bytes()
            output = StringIO()
            with patch.object(sys, "argv", ["ice_db.py", "core", str(path), "--show-secret"]), \
                    patch("sys.stdin.isatty", return_value=True), redirect_stdout(output), \
                    patch.object(output, "isatty", return_value=True):
                main()
            result = output.getvalue()
            self.assertIn("Режим: Логин и пароль\n", result)
            self.assertIn("Логин: fixture\n", result)
            self.assertIn("Пароль: используйте исходный пароль TURN\n", result)
            self.assertNotIn(password, result)
            key = hashlib.md5(f"{username}:{domain}:{password}".encode(), usedforsecurity=False).hexdigest()
            self.assertNotIn(key, result)
            self.assertEqual(path.read_bytes(), before)

    def test_core_connection_rejects_invalid_rest_secret(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.sqlite3"
            configure(path, "ice.example.test", "admin@example.test", "", "fixture",
                      "rest-fixture-only-" * 4, auth_mode="rest")
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("UPDATE turn_secret SET value='invalid-fixture-secret'")
            before = path.read_bytes()
            command = [sys.executable, str(Path(__file__).resolve().parents[1] / "ice_db.py"),
                       "core", str(path)]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertNotIn("invalid-fixture-secret", result.stderr)
            self.assertEqual(path.read_bytes(), before)

    def test_invalid_runtime_update_preserves_existing_settings(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.sqlite3"
            args = (path, "ice.example.test", "admin@example.test", "", "fixture", "static-fixture-only")
            configure(*args)
            before = path.read_bytes()
            for options in ({"auth_mode": "typo"}, {"user_quota": 0}, {"total_quota": 1},
                            {"max_bps": 126_000_000}, {"tls_port": 3478}, {"turn_port": 65536},
                            {"max_bps": 4_294_967_296, "bps_capacity": 4_294_967_296},
                            {"bps_capacity": 4_294_967_296}):
                with self.subTest(options=options), self.assertRaises(ValueError):
                    configure(*args, **options)
                self.assertEqual(path.read_bytes(), before)
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("UPDATE ice_config SET auth_mode='unknown'")
            with self.assertRaisesRegex(ValueError, "неизвестный режим"):
                load_runtime(path)

    def test_default_bandwidth_admission_allows_thirty_peers_and_reconnect(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.sqlite3"
            configure(path, "ice.example.test", "admin@example.test", "", "fixture", "static-fixture-only")
            settings = load_runtime(path)
            # Coturn reserves max_bps on Allocate even for an idle connection.
            # A meeting needs 60 allocations, plus 60 replacements and 4 probes.
            self.assertGreaterEqual(settings.user_quota, 124)
            self.assertGreaterEqual(settings.total_quota, 124)
            self.assertGreaterEqual(settings.bps_capacity // settings.max_bps, 124)


if __name__ == "__main__":
    unittest.main()
