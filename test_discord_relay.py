"""Loopback-only Discord contract tests. Real Ed25519 signatures, no external account."""
import asyncio
import json
import secrets
import time
import unittest
from uuid import UUID, uuid4

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from decisions import iso
from discord_relay import create_app


APP, GUILD, CHANNEL, ACTOR, OTHER = (str(100000000000000000 + i) for i in range(5))
ROOT = "/v1/decisions"


class DiscordRelay(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.signer = Ed25519PrivateKey.generate()
        key = self.signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.token = secrets.token_urlsafe(32)
        self.secret = getattr(self, "relay_secret", None) or secrets.token_urlsafe(32)
        self.auth = {"Authorization": "Bearer " + self.secret}
        self.messages = {}
        self.offline = False
        rest = web.Application()
        route = f"/channels/{CHANNEL}/messages"
        rest.router.add_post(route, self.discord)
        rest.router.add_get(route + "/{message}", self.discord)
        rest.router.add_patch(route + "/{message}", self.discord)
        server = TestServer(rest)
        await server.start_server()
        self.addAsyncCleanup(server.close)
        app = create_app(application_id=APP, public_key=key.hex(), guild_id=GUILD,
                         channel_id=CHANNEL, actor_id=ACTOR, secret=self.secret,
                         bot_token=self.token, api=str(server.make_url("/")).rstrip("/"))
        self.client = TestClient(TestServer(app))
        await self.client.start_server()
        self.addAsyncCleanup(self.client.close)

    async def discord(self, request):
        if request.headers.get("Authorization") != "Bot " + self.token:
            raise web.HTTPUnauthorized()
        if self.offline:
            raise web.HTTPServiceUnavailable()
        if request.method == "POST":
            mid = str(200000000000000000 + len(self.messages))
            self.messages[mid] = dict(await request.json(), id=mid, channel_id=CHANNEL,
                                      author=dict(id=APP, bot=True))
        else:
            mid = request.match_info["message"]
            if mid not in self.messages:
                raise web.HTTPNotFound()
            if request.method == "PATCH":
                self.messages[mid].update(await request.json())
        return web.json_response(self.messages[mid])

    def payload(self, ttl=120, window=False):
        if window:
            heading = "Maintenance window"
            text = f"node1 · agent → root · session {uuid4()}\nEnd to block the next command."
            buttons = [("stop", "End window", "danger"), ("flag", "End and flag in audit", "default")]
        else:
            heading = "Sudo request"
            text = '**node1** · agent → root (uid 0)\n```\n{"argv":["/usr/bin/id"]}\n```'
            buttons = [("approve", "Approve once", "primary"), ("deny", "Deny", "danger")]
        return dict(actorId=ACTOR, heading=heading, text=text, requestId=str(uuid4()),
                    expiresAt=iso(time.time() + ttl),
                    choices=[dict(id=k, label=v, style=s) for k, v, s in buttons])

    async def create(self, **options):
        body = self.payload(**options)
        response = await self.client.post(ROOT, json=body, headers=self.auth)
        self.assertEqual(response.status, 200)
        result = await response.json()
        self.assertEqual(result["state"], "pending")
        self.assertEqual(result["requestId"], body["requestId"])
        self.assertEqual(result["expiresAt"], body["expiresAt"])
        UUID(result["messageId"])
        self.path = ROOT + "/" + body["requestId"]
        self.message = self.messages[next(reversed(self.messages))]
        self.assertEqual(self.message["allowed_mentions"]["parse"], [])
        self.assertNotIn(self.secret, json.dumps(self.message))
        self.assertNotIn(self.token, json.dumps(self.message))
        return result

    async def read(self):
        response = await self.client.get(self.path, headers=self.auth)
        self.assertEqual(response.status, 200)
        return await response.json()

    def click(self, index=0):
        button = self.message["components"][0]["components"][index]
        return dict(type=3, id=str(300000000000000000 + secrets.randbelow(10**16)),
                    application_id=APP, channel_id=CHANNEL, guild_id=GUILD,
                    member={"user": {"id": ACTOR}}, message=self.message.copy(),
                    data={"component_type": 2, "custom_id": button["custom_id"]})

    async def interact(self, event, invalid=False, age=0):
        stamp = str(int(time.time()) - age)
        raw = json.dumps(event).encode()
        signature = self.signer.sign(stamp.encode() + raw)
        headers = {"Content-Type": "application/json", "X-Signature-Timestamp": stamp,
                   "X-Signature-Ed25519": signature.hex()}
        async with self.client.post("/interactions", headers=headers,
                                    data=raw + b" " if invalid else raw) as r:
            await r.read()
            self.assertLess(r.status, 500)
            return r

    async def test_signed_ping_and_authenticated_producer(self):
        ping = dict(type=1, application_id=APP)
        self.assertEqual((await self.interact(ping, invalid=True)).status, 401)
        pong = await self.interact(ping)
        self.assertEqual((await pong.json())["type"], 1)
        body = self.payload()
        for auth in ({}, {"Authorization": "Bearer wrong"}):
            self.assertIn((await self.client.post(ROOT, json=body, headers=auth)).status, (401, 403))
        body["actorId"] = OTHER
        self.assertGreaterEqual((await self.client.post(ROOT, json=body, headers=self.auth)).status, 400)
        self.assertFalse(self.messages)
        await self.create()
        for op in (self.client.get, self.client.delete):
            self.assertIn((await op(self.path)).status, (401, 403))

    async def test_approval_is_bound_and_first_click_wins(self):
        initial = await self.create()
        yes, no = self.click(), self.click(1)
        self.assertEqual((await self.interact(yes)).status, 200)
        approved = await self.read()
        self.assertEqual(approved["state"], "resolved")
        self.assertEqual(approved["choiceId"], "approve")
        self.assertEqual(approved["actorId"], ACTOR)
        self.assertTrue(approved["decidedAt"])
        for field in ("messageId", "requestId", "expiresAt"):
            self.assertEqual(approved[field], initial[field])
        await self.interact(yes)
        await self.interact(no)
        self.assertEqual(await self.read(), approved)

    async def test_wrong_binding_and_signature_never_resolve(self):
        pending = await self.create()
        event = self.click()
        await self.interact(event, invalid=True)
        await self.interact(event, age=600)
        for override in (dict(member={"user": {"id": OTHER}}), dict(guild_id=OTHER),
                         dict(application_id=OTHER), dict(channel_id=OTHER),
                         dict(message=dict(self.message, id=OTHER)),
                         dict(data=dict(event["data"], custom_id="unknown"))):
            with self.subTest(field=next(iter(override))):
                await self.interact(dict(event, **override))
                self.assertEqual(await self.read(), pending)
        await self.interact(self.click(1))
        self.assertEqual((await self.read())["choiceId"], "deny")

    async def test_displayed_operation_and_controls_are_bound(self):
        pending = await self.create()
        for change in ("text", "button"):
            event = json.loads(json.dumps(self.click()))
            if change == "text":
                event["message"]["content"] = "Different operation"
            else:
                event["message"]["components"][0]["components"][0]["label"] = "Deny"
            await self.interact(event)
            self.assertEqual(await self.read(), pending)

    async def test_lost_window_controls_block_reuse(self):
        await self.create(window=True, ttl=900)
        self.message["components"] = []
        self.assertGreaterEqual((await self.client.get(self.path, headers=self.auth)).status, 400)

    async def test_crossed_messages_and_concurrent_choices(self):
        await self.create()
        first_path, first_click = self.path, self.click()
        second = await self.create()
        await self.interact(dict(first_click, message=self.message))
        self.assertEqual(await self.read(), second)
        await asyncio.gather(self.interact(self.click()), self.interact(self.click(1)))
        result = await self.read()
        self.assertEqual(result["state"], "resolved")
        self.assertIn(result["choiceId"], ("approve", "deny"))
        self.assertEqual(await self.read(), result)
        self.path = first_path
        self.assertEqual((await self.read())["state"], "pending")

    async def test_cancel_and_expiry_block_late_clicks(self):
        await self.create()
        click = self.click()
        response = await self.client.delete(self.path, headers=self.auth)
        self.assertEqual(response.status, 200)
        await self.interact(click)
        self.assertEqual((await self.read())["state"], "revoked")
        await self.create(ttl=1)
        click = self.click()
        await asyncio.sleep(1.1)
        await self.interact(click)
        self.assertEqual((await self.read())["state"], "expired")

    async def test_window_stop(self):
        pending = await self.create(window=True, ttl=900)
        self.assertEqual(await self.read(), pending)
        await self.interact(self.click())
        self.assertEqual((await self.read())["choiceId"], "stop")

    async def test_outage_blocks_new_requests_and_window_reuse(self):
        await self.create(window=True, ttl=900)
        self.offline = True
        self.assertGreaterEqual((await self.client.get(self.path, headers=self.auth)).status, 400)
        response = await self.client.post(ROOT, headers=self.auth, json=self.payload())
        self.assertGreaterEqual(response.status, 400)
