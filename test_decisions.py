"""Eldstad contract checks with an in-memory clock and no network."""
import unittest
from unittest.mock import patch
from uuid import uuid4

import decisions


class DecisionContract(unittest.TestCase):
    def setUp(self):
        self.now = 1900000000
        self.clock = self.enterContext(patch.object(decisions.time, 'time', return_value=self.now))
        self.boot = self.enterContext(patch.object(decisions, 'now', return_value=10))
        self.call = self.enterContext(patch.object(decisions, 'call'))
        actor = str(uuid4())
        self.req = decisions.Decision(actor, "Review", "Check identity",
            [("approve", "Approve once", "primary"), ("deny", "Deny", "danger")],
            120, endpoint="example.invalid")
        pending = dict(requestId=self.req.key, messageId=str(uuid4()), state="pending",
                       actorId=None, choiceId=None, decidedAt=None, expiresAt=self.req.payload["expiresAt"])
        self.call.return_value = pending
        self.assertIsNone(self.req.read("POST"))
        self.clock.return_value += 2
        self.allowed = dict(pending, state="resolved", actorId=actor, choiceId="approve",
                            decidedAt=decisions.iso(self.now+1))

    def test_binding_and_state(self):
        for key, value in [
            ("actorId", str(uuid4())), ("requestId", str(uuid4())), ("messageId", str(uuid4())),
            ("expiresAt", decisions.iso(self.now+119)), ("decidedAt", decisions.iso(self.now-1)),
            ("decidedAt", decisions.iso(self.now+5)), ("choiceId", "hour"),
            ("state", "revoked"), ("state", "pending")
        ]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.call.return_value = {**self.allowed, key: value}
                self.req.read()

    def test_explicit_decisions(self):
        for choice in ("approve", "deny"):
            self.call.return_value = dict(self.allowed, choiceId=choice)
            self.assertEqual(choice, self.req.read())

    def test_deadlines(self):
        self.clock.return_value = self.now + 120
        with self.assertRaises(TimeoutError):
            self.req.read()
        self.clock.return_value = self.now + 1
        self.boot.return_value += 120
        with self.assertRaises(TimeoutError):
            self.req.read()
