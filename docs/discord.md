# Discord approvals

The host sends requests to a small relay over HTTPS. The relay posts a bot
message in one private Discord server channel. Discord sends the user's
button click to the relay, which verifies the signature and checks the
application, server, channel, user, message, request, choice and deadline.
The host polls the relay and enforces the same local authorization checks
as the Eldstad client. A Discord incoming webhook alone cannot handle clicks.

## Configure a dedicated application

1. Use one relay process, Discord application and dedicated channel per
   managed host. Run the relay on a trusted service separate from the
   worker. Keep the bot token off the managed host. The relay and its TLS
   terminator can authorize root and must be protected accordingly.
2. Create an application in the [Discord developer portal](https://discord.com/developers/applications).
   Install its bot in the server. In the private text channel grant only
   View Channel, Read Message History, Send Messages and Embed Links.
   Limit channel visibility to the approver and bot. Check inherited roles
   and administrators. Enable notifications and test on the intended device.
   The bot uses [REST messages](https://docs.discord.com/developers/resources/message)
   and [signed interactions](https://docs.discord.com/developers/interactions/overview).
   It does not need Gateway intents or administrator privileges.
3. Record the application ID and Ed25519 public key from General Information.
   With Discord Developer Mode enabled, copy the server, channel and
   approver user IDs. Verify the account independently. Use numeric IDs
   as strings. Never use a display name for authorization.
4. As a dedicated unprivileged service account, create a private directory
   outside the repo with mode 0700. Use a secret manager to populate
   `relay.json` there with mode 0600. Set `secret` to a new independent
   32-byte random value encoded as unpadded URL-safe base64 (43 characters).
   Keep the bot token and relay secret out of shell arguments and logs.

```json
{
  "application_id": "APPLICATION_ID",
  "public_key": "HEX_PUBLIC_KEY",
  "guild_id": "SERVER_ID",
  "channel_id": "PRIVATE_CHANNEL_ID",
  "actor_id": "APPROVER_USER_ID",
  "bot_token": "BOT_TOKEN",
  "secret": "HOST_SPECIFIC_RELAY_SECRET"
}
```

## Run the relay

Use Python 3.11+ in an isolated environment. Start one process from
the repository root under the service account.

```sh
python3 -m venv /opt/agent-relay/venv
/opt/agent-relay/venv/bin/python -m pip install -r requirements-discord.txt
/opt/agent-relay/venv/bin/python discord_relay.py /etc/agent-relay/relay.json
```

The relay listens on `127.0.0.1:8765`. Put a trusted HTTPS reverse proxy
in front of it with a publicly valid certificate. Preserve the request body
and signature headers unchanged. Disable caching, request body logging and
authorization header logging. Apply request limits at the proxy.

| Route | Access |
| --- | --- |
| `POST /interactions` | Discord must reach this from the internet. Every request requires a valid signature. |
| `POST /v1/decisions`, `GET` and `DELETE /v1/decisions/{id}` | Restrict to the managed host. Forward the Authorization header. Every request requires the relay bearer secret. |

Set the application’s Interactions Endpoint URL to
`https://approvals.example.org/interactions`. Discord verifies it with
a signed ping. Synchronize clocks on the host and relay. Do not expose
any new inbound port on the SSH target.

## Install and verify

Follow the [worker isolation checks](../README.md#verify-independence-before-installation)
and SSH key setup first. From the trusted administrator workstation run

```sh
python3 hosts/bootstrap.py node1 --confirm-isolation --address node1.example.org \
  --admin operator --public-key ~/.ssh/agent-node1.pub \
  --discord-relay approvals.example.org --actor "$DISCORD_USER_ID"
```

Paste only the relay secret at the hidden provider prompt. Use the same
actor ID as the relay. The SSH user defaults to `agent`. Add
`--agent-user codex-agent` to install with the former username.
Verify [denial and approval](../README.md#verify-the-first-request)
and confirm that only the designated user can act. Test timeout by
leaving a request unanswered. Confirm the host journal before trusting
the result. Discord records a choice, not proof of command completion.

## Operation and recovery

- The relay keeps decisions in process memory. A restart loses pending
  approvals and stops further use of existing windows. Retry with a fresh
  SSH request. Never run multiple replicas. Stale Discord buttons can
  remain visible after expiry or restart. They cannot resolve a new request.
- A window uses a second message with stop controls. Before each subsequent
  command the relay fetches that message from Discord. A missing control,
  API outage or rate limit blocks reuse. If a click fails to reach the
  relay, it has no effect. If a stop is unconfirmed, stop the worker and
  terminate its session from independent recovery access.
- Discord retains the message according to channel policy. The host stores
  the Discord message ID in its existing UUID field. Recover the decimal ID
  with `UUID(record["message"]).int` using Python's `uuid.UUID`.
- On suspected compromise stop the relay and worker, end active sessions,
  rotate the bot token and host secret, review audit records and reprovision
  using the new secret. A relay outage never falls back to another provider.
