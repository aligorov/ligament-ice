"""Exercise Certbot retry logic with a local settings database and a mocked ACME client."""

from pathlib import Path
import subprocess
import tempfile
import unittest

from ice_db import configure


PROJECT = Path(__file__).resolve().parents[1]


class CertbotBootstrapTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = (PROJECT / "start_certbot.sh").read_text()

    def simulate(self, initial, failures, incomplete=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            live = root / "live" / "fixture.invalid"
            live.mkdir(parents=True)
            if initial != "empty":
                (live / "fullchain.pem").write_text("certificate")
            if initial in ("empty-key", "complete"):
                (live / "privkey.pem").write_text("key" if initial == "complete" else "")
            db = root / "ice.sqlite3"
            configure(db, "fixture.invalid", "fixture@example.invalid", "", "fixture", "turn-fixture-only")
            mock = """
                calls=0
                certbot() {
                    case "$1" in
                    certonly)
                        calls=$((calls + 1))
                        echo "issue $calls" >> events
                        if [ "$calls" -le "$failures" ]; then return 1; fi
                        echo certificate > live/fixture.invalid/fullchain.pem
                        if [ "$incomplete" = yes ] && [ "$calls" = 1 ]; then return 0; fi
                        echo key > live/fixture.invalid/privkey.pem
                        ;;
                    renew) echo renew >> events; exit 0 ;;
                    *) exit 88 ;;
                    esac
                }
                sleep() { echo "wait $1" >> events; }
                apply_certificate_permissions() { :; }
            """
            settings = f"failures={failures}\nincomplete={'yes' if incomplete else 'no'}\n"
            script = self.script.replace("/opt/ligament-ice/ice_db.py certbot", f'"{PROJECT / "ice_db.py"}" certbot "$1"')
            script = script.replace(
                '/bin/sh /opt/ligament-ice/cert_permissions.sh "$DOMAIN"', 'apply_certificate_permissions "$DOMAIN"'
            ).replace("/etc/letsencrypt", directory)
            script = script.replace("set -eu\n", "set -eu\n" + settings + mock, 1)
            subprocess.run(
                ["/bin/sh", "-c", script, "test-certbot", str(db)],
                cwd=root, capture_output=True, check=True, timeout=30,
            )
            return (root / "events").read_text().splitlines()

    def test_existing_certificate_skips_issuance(self):
        self.assertEqual(self.simulate("complete", 0), ["renew"])

    def test_missing_or_empty_key_requires_issuance(self):
        for initial in ["empty", "cert-only", "empty-key"]:
            with self.subTest(initial=initial):
                self.assertEqual(self.simulate(initial, 0), ["issue 1", "renew"])

    def test_retry_delay_is_capped_and_then_renewal_starts(self):
        self.assertEqual(self.simulate("empty", 4), [
            "issue 1", "wait 900", "issue 2", "wait 1800", "issue 3", "wait 3600",
            "issue 4", "wait 3600", "issue 5", "renew",
        ])

    def test_success_exit_without_key_still_retries(self):
        self.assertEqual(self.simulate("empty", 0, incomplete=True),
                         ["issue 1", "wait 900", "issue 2", "renew"])


if __name__ == "__main__":
    unittest.main()
