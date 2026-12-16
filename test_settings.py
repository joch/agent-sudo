"""Configuration checks without SSH, sudo or network access."""
import unittest
from uuid import uuid4

from hosts.settings import validate


class Settings(unittest.TestCase):
    def setUp(self):
        self.config = dict(host="node-1", admin="operator",
                           endpoint="chat.example.org:8443", actor=str(uuid4()))

    def test_roundtrip(self):
        self.assertEqual(validate(**self.config), dict(self.config, agent_user="agent", provider="eldstad"))

    def test_provider_binding(self):
        discord = dict(self.config, provider="discord", actor="123456789012345678")
        self.assertEqual(validate(**discord)["provider"], "discord")
        for actor in ("", "user", self.config["actor"], "01", str(2**64)):
            with self.assertRaises(ValueError):
                validate(**dict(discord, actor=actor))
        for provider in ("unknown", "eldstad"):
            with self.assertRaises(ValueError):
                validate(**dict(discord, provider=provider))

    def test_agent_user(self):
        for name in ("agent", "codex-agent", "build_2", "x"*32):
            self.assertEqual(validate(**self.config, agent_user=name)["agent_user"], name)
        for name in ("", "operator", "root", "agent-review", "agent-sudo", "all", "ALL",
                     "123", "-o", "a,b", "a\n", "a/b", "a*", "a b", "a%u", "x"*33):
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate(**self.config, agent_user=name)

    def test_reject_ambiguous_values(self):
        cases = {
            "host": ["ALL", "all", "node\nother", "-n", "node ::", "*.example.org"],
            "admin": ["agent-review", "agent", "-oProxy", "user@other"],
            "endpoint": ["https://chat.example.org", "user@chat", "chat:0", "chat:65536",
                         "chat/path", "chat#fragment", "chat:443?query", "chat..example"],
            "actor": ["", "me", "00000000-0000-0000-0000-000000000000"],
        }
        for field, values in cases.items():
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    validate(**{**self.config, field: value})

    def test_report_policy(self):
        from hosts.settings import report_mode
        for mode in ("program", "arguments", "card-program", "card-arguments", "off"):
            self.assertEqual(report_mode("eldstad", mode), mode)
        self.assertEqual(report_mode("discord", "off"), "off")
        for provider, mode in (("discord", "card-arguments"), ("discord", "arguments"), ("discord", "program"),
                               ("eldstad", "unknown"), ("eldstad", "")):
            with self.assertRaises(ValueError):
                report_mode(provider, mode)

    def test_window_policy(self):
        from hosts.settings import window_limit
        for minutes in (0, 15, 60):
            self.assertEqual(window_limit(minutes), str(minutes))
        for value in (True, None, 15.0, "15", -1, 1, 30, 120):
            with self.subTest(value=value), self.assertRaises(ValueError):
                window_limit(value)

    def test_connection_context(self):
        from hosts.settings import connection_context
        for client, server in (("192.0.2.1", "192.0.2.2"), ("2001:db8::1", "2001:db8::2")):
            self.assertEqual(connection_context(f"{client} 43001 {server} 2222"),
                             f"host={client},addr={client},laddr={server},lport=2222")
        for value in ("", "host 1 127.0.0.1 22", "127.0.0.1 0 127.0.0.1 22",
                      "127.0.0.1 1 127.0.0.1 65536", "127.0.0.1 1 127.0.0.1 22,user=x",
                      "::1%zone 1 ::1 22", "::1 1 127.0.0.1 22"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                connection_context(value)

    def test_requires_isolation_confirmation(self):
        import subprocess
        import sys
        result = subprocess.run([sys.executable, "-B", "hosts/bootstrap.py", "node-1",
                                 "--admin", "operator", "--eldstad", "chat.example.org",
                                 "--actor", self.config["actor"], "--public-key", "example.pub"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--confirm-isolation", result.stderr)

    def test_bootstrap_forwards_route_and_window_limit(self):
        import sys
        from pathlib import Path
        from unittest.mock import patch
        with patch.object(sys, "path", [str(Path("hosts").resolve()), *sys.path]):
            from hosts import bootstrap
        args = ["bootstrap.py", "node-1", "--admin", "operator",
                "--eldstad", "chat.example.org", "--actor", self.config["actor"],
                "--public-key", "example.pub", "--confirm-isolation"]
        for limit in (0, 15, 60):
            flags = ["--max-window-minutes", str(limit), "--agent-user", "codex-agent"] if limit else []
            with self.subTest(limit=limit), patch.object(sys, "argv", args + flags), \
                    patch.object(sys.stdin, "isatty", return_value=True), \
                    patch.object(Path, "read_text", return_value="public"), \
                    patch.object(bootstrap, "bundle", return_value="payload") as bundle, \
                    patch.object(bootstrap.sp, "call", return_value=0) as ssh:
                self.assertEqual(bootstrap.main(), 0)
                self.assertEqual(bundle.call_args.args[-1], limit)
                self.assertEqual(bundle.call_args.kwargs["agent_user"], "codex-agent" if limit else "agent")
                self.assertEqual(ssh.call_args.args[0][-2], "operator@node-1")
                self.assertTrue(ssh.call_args.args[0][-1].endswith(' "$SSH_CONNECTION"'))
