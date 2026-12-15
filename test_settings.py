"""Configuration checks without SSH, sudo or network access."""
import unittest
from uuid import uuid4

from hosts.settings import validate


class Settings(unittest.TestCase):
    def setUp(self):
        self.config = dict(host="node-1", admin="operator",
                           endpoint="chat.example.org:8443", actor=str(uuid4()))

    def test_roundtrip(self):
        self.assertEqual(validate(**self.config), self.config)

    def test_reject_ambiguous_values(self):
        cases = {
            "host": ["ALL", "all", "node\nother", "-n", "node ::", "*.example.org"],
            "admin": ["agent-review", "codex-agent", "-oProxy", "user@other"],
            "endpoint": ["https://chat.example.org", "user@chat", "chat:0", "chat:65536",
                         "chat/path", "chat#fragment", "chat:443?query", "chat..example"],
            "actor": ["", "me", "00000000-0000-0000-0000-000000000000"],
        }
        for field, values in cases.items():
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    validate(**{**self.config, field: value})
