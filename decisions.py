"""Outbound HTTPS client for Eldstad and the Discord relay."""
import http.client
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID, uuid4


def now():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def iso(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(
        timespec="milliseconds").replace("+00:00", "Z")


def call(method, payload, endpoint, provider="eldstad"):
    credential = Path("webhook").read_text().strip()
    if provider == "eldstad":
        url = urlsplit(credential)
        match = re.fullmatch(r"/api/hooks/incoming/([^/]+)/([A-Za-z0-9_-]{43})", url.path)
        if not match or url.scheme != "https" or url.netloc != endpoint or url.query or url.fragment:
            raise ValueError()
        path = f"/api/integrations/{UUID(match[1])}/decisions"
        token = match[2]
    elif provider == "discord" and re.fullmatch(r"[A-Za-z0-9_-]{43}", credential):
        url = urlsplit("https://" + endpoint)
        path, token = "/v1/decisions", credential
    else:
        raise ValueError("Invalid provider or credential")
    if method != "POST":
        path += "/" + payload["requestId"]
    client = http.client.HTTPSConnection(url.hostname, url.port, timeout=3)
    try:
        headers = {"Authorization": "Bearer " + token}
        body = None
        if method == "POST":
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload)
        client.request(method, path, body, headers)
        response = client.getresponse()
        if response.status != 200:
            raise ValueError()
        return json.loads(response.read(8192))
    finally:
        client.close()


class Decision:
    def __init__(self, actor, heading, text, buttons, ttl, *, endpoint, until=None, provider="eldstad"):
        self.provider = provider
        self.endpoint = endpoint
        if not actor or len(text) > 2000 or ttl <= 0:
            raise ValueError()
        self.start = time.time()
        self.end = min(self.start + ttl, until) if until else self.start + ttl
        self.deadline = now() + self.end - self.start
        self.key = str(uuid4())
        self.message = None
        self.decided_at = None
        self.payload = dict(actorId=actor, heading=heading, text=text,
                            requestId=self.key, expiresAt=iso(self.end),
                            choices=[dict(id=k, label=v, style=s) for k, v, s in buttons])

    def active(self):
        return now() < self.deadline and self.start <= time.time() < self.end

    def read(self, method="GET"):
        if not self.active():
            raise TimeoutError()
        result = call(method, self.payload, self.endpoint, self.provider)
        if not self.active():
            raise TimeoutError()
        if (result["requestId"] != self.key or
                result["expiresAt"] != self.payload["expiresAt"]):
            raise ValueError()
        if method == "POST" and self.message is None:
            self.message = str(UUID(result["messageId"]))
        if not self.message or result["messageId"] != self.message:
            raise ValueError()
        if result["state"] == "pending":
            if any(result[k] is not None for k in ("actorId", "choiceId", "decidedAt")):
                raise ValueError()
            return None
        if (result["state"] != "resolved" or result["actorId"] != self.payload["actorId"]
                or result["choiceId"] not in [c["id"] for c in self.payload["choices"]]):
            raise ValueError()
        when = datetime.fromisoformat(result["decidedAt"])
        if (not when.tzinfo or not self.start <= when.timestamp() <= time.time()
                or when.timestamp() >= datetime.fromisoformat(result["expiresAt"]).timestamp()):
            raise ValueError()
        self.decided_at = when.timestamp()
        return result["choiceId"]

    def cancel(self):
        try:
            call("DELETE", self.payload, self.endpoint, self.provider)
        except Exception:
            pass  # The local request is already unusable.
