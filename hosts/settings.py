"""Public installation settings. Credentials never belong here."""
import re
from uuid import UUID


def validate(host, admin, endpoint, actor, *, agent_user="agent", provider="eldstad"):
    def dns(name):
        return len(name) <= 253 and all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
            for part in name.split("."))

    domain, sep, port = endpoint.partition(":")
    if not dns(host) or not re.match("[a-z]", host) or host == "all":
        raise ValueError("Expected a lowercase DNS hostname beginning with a letter")
    if not dns(domain) or (sep and (not re.fullmatch("[1-9][0-9]{0,4}", port) or int(port)>65535)):
        raise ValueError("Expected decision service hostname with optional port")
    # The same literal username is used in sshd_config, sudoers and useradd.
    if (not re.fullmatch("[a-z][a-z0-9_-]{0,31}", agent_user)
            or agent_user in ("root", "all", "agent-review", "agent-sudo")):
        raise ValueError("Expected a dedicated lowercase SSH account name")
    if not re.fullmatch("[a-z_][a-z0-9_-]{0,31}", admin) or admin in (agent_user, "agent-review"):
        raise ValueError("Expected a separate admin account")
    if provider == "discord":
        if not re.fullmatch(r"[1-9][0-9]{16,19}", actor) or int(actor) >= 2**64:
            raise ValueError("Expected a numeric Discord user ID")
    elif provider != "eldstad":
        raise ValueError("Unknown decision provider")
    elif str(UUID(actor)) != actor or not UUID(actor).int:
        raise ValueError("Expected a canonical Eldstad user UUID")
    return dict(host=host, admin=admin, endpoint=endpoint, actor=actor,
                agent_user=agent_user, provider=provider)


def report_mode(provider, mode):
    if mode == "off" or (provider == "eldstad" and mode in (
            "program", "arguments", "card-program", "card-arguments")):
        return mode
    raise ValueError("Invalid Eldstad reporting mode or provider")


def window_limit(minutes):
    if type(minutes) is not int or minutes not in (0, 15, 60):
        raise ValueError("Expected 0, 15 or 60 minutes")
    return str(minutes)


def connection_context(connection):
    """Build sshd -C input from the server-provided SSH_CONNECTION tuple."""
    from ipaddress import ip_address
    client, source, server, port = connection.split()
    if "%" in connection or ip_address(client).version != ip_address(server).version:
        raise ValueError("Expected two addresses from the same IP family")
    for number in (source, port):
        if not re.fullmatch("[1-9][0-9]{0,4}", number) or int(number) > 65535:
            raise ValueError("Expected an SSH port")
    return f"host={client},addr={client},laddr={server},lport={port}"
