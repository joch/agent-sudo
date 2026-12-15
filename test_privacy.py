"""Use synthetic examples only. Never include a real credential in a test."""
from pathlib import Path
import unittest

from hosts.privacy import reject_sensitive, safe_label


class PrivacyTests(unittest.TestCase):
    def assert_rejected(self, *values):
        with self.assertRaises(ValueError) as err:
            reject_sensitive(*values)
        self.assertEqual(str(err.exception), "Sensitive or unsafe command text")

    def test_existing_rules(self):
        for value in ("passWORD", "passwd", "secrets", "TOKEN", "credential",
                      "Authorization", "Bearer", "api_key", "API-key", "apikey",
                      "private key", "PRIVATE_KEY", "private-key", "privatekey",
                      "ssh://example.invalid", "a" * 48):
            with self.subTest(value=value):
                self.assert_rejected(value)

    def test_untrusted_fields(self):
        self.assert_rejected("Inspect cookie: example", "/usr/bin/id")
        self.assert_rejected("Reason", "/usr/bin/id", "--auth=synthetic")
        self.assert_rejected("/opt/secret/diagnostic")
        self.assert_rejected("bad\nreason")
        self.assert_rejected("invisible\u200bseparator")

    def test_credentials(self):
        for item in ("--passphrase", "--pass=example", "--access-key", "--client-key",
                     "--cookie", "Set-Cookie: example", "AUTH=example", "SESSION_ID=test",
                     "DB_PASS=sample", "REDIS_URL=sample", "AWS_ACCESS_KEY_ID=test",
                     "Basic ZGVtbw==", "user:sample@example.invalid", "api key: demo",
                     "https://example.invalid/path", "example.invalid/api/hooks/incoming/demo",
                     "ghp_" + "x" * 20, "sk-" + "x" * 20, "xoxb-" + "1" * 20,
                     "eyJ" + "x" * 6 + ".payload.signature", "AKIA" + "X" * 16):
            with self.subTest(item=item):
                self.assert_rejected("Check", "/usr/bin/printf", item)

    def test_short_options(self):
        for binary, flag in (("curl", "-u"), ("curl", "-H"), ("curl", "-bexample"),
                             ("mysql", "-psample"), ("docker", "login"), ("sshpass", "-p")):
            with self.subTest(binary=binary, flag=flag):
                self.assert_rejected("Maintenance", "/usr/bin/" + binary, flag, "demo")

    def test_benign_admin(self):
        for argv in (("id",), ("whoami",), ("systemctl", "status", "ssh"),
                     ("journalctl", "-u", "ssh", "-p", "warning", "--no-pager"),
                     ("apt-get", "update"), ("ss", "-ltnp"), ("df", "-h"),
                     ("docker", "ps"), ("ls", "/var/log/auth.log"),
                     ("sh", "-c", "echo ok"), ("uptime", "-p"), ("printf", "")):
            with self.subTest(argv=argv):
                reject_sensitive("Weekly maintenance", *argv)
                reject_sensitive("sudo " + " ".join(argv))

    def test_label(self):
        self.assertEqual(safe_label(Path("/usr/bin/id")), "id")
        self.assertEqual(safe_label("/opt/internal/check-v1.2"), "check-v1.2")
        for value in ("", "/", "..", "/usr/bin/.hidden", "/opt/secret",
                      "/usr/bin/foo\nbar", "/usr/bin/foo bar", "/opt/" + "z" * 90,
                      "/usr/bin/ghp_" + "x" * 20):
            with self.subTest(value=value):
                self.assertEqual(safe_label(value), "[redacted]")
