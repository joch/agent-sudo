"""Single-host Discord decision relay. Run one process behind HTTPS."""
import asyncio
from dataclasses import dataclass
from datetime import datetime
import hashlib
import hmac
import json
from pathlib import Path
import re
import sys
import time
from uuid import UUID

from aiohttp import ClientSession, ClientTimeout, web, ClientError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from decisions import iso


def snowflake(value):
    return isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{16,19}", value) and int(value) < 2**64


# Labels and semantics belong to the relay, never to the requester.
BUTTONS = {
    "approve": ("Approve once", 1), "deny": ("Deny", 4),
    "quarter": ("Root for 15 min", 2), "hour": ("Root for 1 hour", 2),
    "stop": ("End window", 4), "flag": ("End and flag in audit", 2),
}
OFFERS = [("approve", "deny"), ("approve", "deny", "quarter"),
          ("approve", "deny", "quarter", "hour"), ("stop", "flag")]


@dataclass
class Entry:
    fingerprint: bytes
    deadline: float
    message: str
    content_hash: bytes
    choices: tuple
    result: dict

    def matches(self, message):
        # Bind the actual displayed operation and button labels, not just the ID.
        rows = message["components"]
        if (self.message != message["id"] or len(rows) != 1 or rows[0]["type"] != 1
                or hashlib.sha256(message["content"].encode()).digest() != self.content_hash):
            return False
        buttons = rows[0]["components"]
        key = self.result["requestId"]
        return len(buttons) == len(self.choices) and all(
            button["type"] == 2 and not button.get("disabled")
            and button["custom_id"] == f"{key}:{choice}"
            and (button["label"], button["style"]) == BUTTONS[choice]
            for button, choice in zip(buttons, self.choices)
        )

    def state(self):
        if self.result["state"] == "pending" and time.time() >= self.deadline:
            self.result["state"] = "expired"
        return self.result["state"]


@web.middleware
async def errors(request, handler):
    # No exception bodies, tokens, command text or interaction payloads in logs.
    try:
        response = await handler(request)
    except web.HTTPException:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
        raise web.HTTPBadRequest() from None
    except (ClientError, TimeoutError):
        raise web.HTTPBadGateway() from None
    response.headers["Cache-Control"] = "no-store"
    return response


def create_app(*, application_id, public_key, guild_id, channel_id, actor_id,
               secret, bot_token, api="https://discord.com/api/v10"):
    if not all(map(snowflake, (application_id, guild_id, channel_id, actor_id))):
        raise ValueError("Invalid Discord ID")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", secret) or not bot_token:
        raise ValueError("Invalid relay credentials")
    verify = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key))
    messages = f"{api}/channels/{channel_id}/messages"
    entries = {}
    create_lock = asyncio.Lock()

    async def discord(method, suffix="", body=None):
        headers = {"Authorization": "Bot " + bot_token,
                   "User-Agent": "DiscordBot (https://github.com/joch/agent-sudo, 1.0)"}
        async with ClientSession(timeout=ClientTimeout(total=2)) as client:
            async with client.request(method, messages + suffix, headers=headers,
                                      json=body, allow_redirects=False) as response:
                if response.status != 200:
                    raise web.HTTPBadGateway()
                return await response.json()

    def authorize(request):
        value = request.headers.get("Authorization", "").encode()
        if not hmac.compare_digest(value, ("Bearer " + secret).encode()):
            raise web.HTTPUnauthorized()

    def check_origin(message):
        if (message["channel_id"] != channel_id or message["author"]["id"] != application_id
                or not snowflake(message["id"])):
            raise web.HTTPForbidden()

    async def create(request):
        authorize(request)
        data = await request.json()
        key = data["requestId"]
        if str(UUID(key)) != key or data["actorId"] != actor_id:
            raise web.HTTPForbidden()
        expires = datetime.fromisoformat(data["expiresAt"])
        if not expires.tzinfo:
            raise web.HTTPBadRequest()
        deadline = expires.timestamp()
        choices = tuple(item["id"] for item in data["choices"])
        if choices not in OFFERS:
            raise web.HTTPBadRequest()
        heading = "Maintenance window" if "stop" in choices else "Sudo request"
        content = f"**{heading}** · Expires <t:{int(deadline)}:R>\n" + data["text"]
        if len(content) > 2000:
            raise web.HTTPBadRequest()
        buttons = [dict(type=2, custom_id=f"{key}:{c}", label=BUTTONS[c][0],
                        style=BUTTONS[c][1]) for c in choices]
        fingerprint = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).digest()
        async with create_lock:
            now = time.time()
            for old in list(entries):
                if entries[old].deadline + 120 < now:
                    del entries[old]
            if key in entries:
                entry = entries[key]
                if fingerprint != entry.fingerprint:
                    raise web.HTTPConflict()
                entry.state()
                return web.json_response(entry.result)
            if not now < deadline <= now + 3610 or len(entries) >= 1024:
                raise web.HTTPBadRequest()
            message = await discord("POST", body=dict(content=content, allowed_mentions={"parse": []},
                                   components=[dict(type=1, components=buttons)]))
            check_origin(message)
            mid = message["id"]
            # The dispatcher uses a fixed 16-byte message field. Preserve every ID bit.
            result = dict(requestId=key, messageId=str(UUID(int=int(mid))), state="pending",
                          actorId=None, choiceId=None, decidedAt=None, expiresAt=data["expiresAt"])
            entry = Entry(fingerprint, deadline, mid, hashlib.sha256(content.encode()).digest(),
                          choices, result)
            if not entry.matches(message):
                raise web.HTTPBadGateway()
            entries[key] = entry
            return web.json_response(result)

    async def status(request):
        authorize(request)
        key = request.match_info["key"]
        entry = entries.get(key)
        if not entry:
            raise web.HTTPNotFound()
        if entry.state() == "pending":
            if request.method == "DELETE":
                entry.result["state"] = "revoked"
                await discord("PATCH", "/" + entry.message, {"components": []})
            elif "stop" in entry.choices:
                # A vanished control or a Discord outage must block window reuse.
                msg = await discord("GET", "/" + entry.message)
                check_origin(msg)
                if entry.state() == "pending" and not entry.matches(msg):
                    raise web.HTTPBadGateway()
        entry.state()
        return web.json_response(entry.result)

    async def interact(request):
        raw = await request.read()
        try:
            stamp = request.headers["X-Signature-Timestamp"]
            signature = bytes.fromhex(request.headers["X-Signature-Ed25519"])
            verify.verify(signature, stamp.encode() + raw)
            if abs(time.time() - int(stamp)) > 60:
                raise web.HTTPUnauthorized()
        except (InvalidSignature, ValueError, KeyError):
            raise web.HTTPUnauthorized() from None
        event = json.loads(raw)
        if event["type"] == 1:
            return web.json_response({"type": 1})
        if (event["type"] != 3 or event["application_id"] != application_id
                or event["guild_id"] != guild_id or event["channel_id"] != channel_id
                or event["member"]["user"]["id"] != actor_id
                or event["data"]["component_type"] != 2):
            raise web.HTTPForbidden()
        message = event["message"]
        check_origin(message)
        key, choice = event["data"]["custom_id"].split(":")
        entry = entries.get(key)
        if not entry or not entry.matches(message) or choice not in entry.choices:
            raise web.HTTPForbidden()
        # One event loop, no await between checking and consuming the pending state.
        if entry.state() != "pending":
            raise web.HTTPConflict()
        entry.result.update(state="resolved", actorId=actor_id, choiceId=choice,
                            decidedAt=iso(time.time()))
        return web.json_response({"type": 7, "data": {
            "components": [], "embeds": [{"description": "Decision: " + BUTTONS[choice][0]}],
            "allowed_mentions": {"parse": []}}})

    app = web.Application(client_max_size=128 * 1024, middlewares=[errors])
    app.router.add_post("/interactions", interact)
    app.router.add_post("/v1/decisions", create)
    app.router.add_get("/v1/decisions/{key}", status, allow_head=False)
    app.router.add_delete("/v1/decisions/{key}", status)
    return app


if __name__ == "__main__":
    config = json.loads(Path(sys.argv[1]).read_text())
    if "api" in config:
        raise SystemExit("Discord API overrides are test-only")
    web.run_app(create_app(**config), host="127.0.0.1", port=8765, access_log=None)
