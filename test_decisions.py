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


class WindowReports(unittest.TestCase):
    def setUp(self):
        self.secret = 'x' * 43
        self.hook = uuid4()
        self.path = f'/api/hooks/incoming/{self.hook}/{self.secret}'
        self.file = self.enterContext(patch.object(decisions.Path, 'read_text',
            return_value='https://chat.example.org' + self.path))
        self.https = self.enterContext(patch.object(decisions.http.client, 'HTTPSConnection'))
        self.client = self.https.return_value
        self.response = self.client.getresponse.return_value
        self.response.status = 200
        self.response.read.return_value = b'ok'

    def test_live_card(self):
        self.enterContext(patch.object(decisions, "now", return_value=10))
        def decision():
            return decisions.Decision("actor", "Window", "host", [("stop", "End", "danger")],
                                      60, endpoint="chat.example.org", hook_id=self.hook)
        parent, child = decision(), decision()
        parent.message = str(uuid4())
        def pending(message):
            self.response.read.return_value = decisions.json.dumps(dict(
                requestId=child.key, messageId=message, state="pending", actorId=None,
                choiceId=None, decidedAt=None, expiresAt=child.payload["expiresAt"])).encode()
        pending(str(uuid4()))
        with self.assertRaises(ValueError):
            child.open_live(parent, "quarter")
        pending(parent.message)
        self.assertIsNone(child.open_live(parent, "quarter"))
        base = f"/api/integrations/{self.hook}/decisions"
        method, path, body, headers = self.client.request.call_args.args
        self.assertEqual((method, path), ("POST", f"{base}/{parent.key}/live"))
        self.assertEqual(decisions.json.loads(body), dict(child.payload, parentChoiceId="quarter"))
        self.assertEqual(headers["Authorization"], "Bearer " + self.secret)
        self.assertIsNone(child.read())
        self.assertEqual(self.client.request.call_args.args[:2], ("GET", f"{base}/{child.key}"))
        event = uuid4()
        self.response.read.return_value = b'{"ok":true}'
        child.event(event, "start", "id")
        method, path, body, headers = self.client.request.call_args.args
        self.assertEqual((method, path), ("POST", f"{base}/{child.key}/events"))
        self.assertEqual(decisions.json.loads(body), dict(eventId=str(event), stage="start", text="id"))
        self.assertNotIn(self.secret, path + body)
        self.response.read.return_value = b'{"ok":false}'
        with self.assertRaises(ValueError):
            child.event(event, "exit", "Exit 0")
        child.cancel()
        self.assertEqual(self.client.request.call_args.args[:2], ("DELETE", f"{base}/{child.key}"))

    def test_delivery(self):
        key = str(uuid4()) + '-start'
        decisions.report('chat.example.org', self.hook, 'Started', key)
        self.https.assert_called_once_with('chat.example.org', None, timeout=3)
        method, path, body, headers = self.client.request.call_args.args
        self.assertEqual((method, path), ('POST', self.path))
        self.assertEqual(decisions.json.loads(body), {'text': 'Started', 'mrkdwn': False})
        self.assertEqual(headers['Idempotency-Key'], key)
        self.assertNotIn(self.secret, body + str(headers))
        self.client.close.assert_called_once()

    def test_changed_channel_is_never_contacted(self):
        other = uuid4()
        with self.assertRaises(ValueError):
            decisions.report('chat.example.org', other, 'Started', 'key')
        with self.assertRaises(ValueError):
            decisions.call('POST', {}, 'chat.example.org', hook_id=other)
        self.https.assert_not_called()

    def test_refuse_origin_mismatch_and_redirects(self):
        with self.assertRaises(ValueError):
            decisions.report('other.example.org', self.hook, 'Started', 'key')
        self.https.assert_not_called()
        for status, body in [(302, b'ok'), (429, b'busy'), (200, b'<html>')]:
            self.response.status = status
            self.response.read.return_value = body
            with self.assertRaises(ValueError):
                decisions.report('chat.example.org', self.hook, 'Started', 'key')
        self.assertEqual(self.client.request.call_count, 3)
