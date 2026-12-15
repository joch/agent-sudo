"""Public installation settings. Credentials never belong here."""
import re
from uuid import UUID


def validate(host, admin, endpoint, actor):
    def dns(name):
        return len(name) <= 253 and all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
            for part in name.split("."))

    domain, sep, port = endpoint.partition(":")
    if not dns(host) or not re.match("[a-z]", host) or host == "all":
        raise ValueError("Expected a lowercase DNS hostname beginning with a letter")
    if not dns(domain) or (sep and (not re.fullmatch("[1-9][0-9]{0,4}", port) or int(port)>65535)):
        raise ValueError("Expected Eldstad hostname with optional port")
    if not re.fullmatch("[a-z_][a-z0-9_-]{0,31}", admin) or admin in ("codex-agent","agent-review"):
        raise ValueError("Expected a separate admin account")
    if str(UUID(actor)) != actor or not UUID(actor).int:
        raise ValueError("Expected a canonical Eldstad user UUID")
    return dict(host=host, admin=admin, endpoint=endpoint, actor=actor)
