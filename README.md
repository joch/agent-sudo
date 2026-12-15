# agent-sudo

Human approval and an audit trail for AI agents running sudo commands over SSH.

When an agent requests root access, the original SSH connection waits.
Review the host, target user, executable, arguments and reason in a private
[Eldstad](https://eldstad.cloud/) channel on desktop or mobile. Choose
**Approve once** or **Deny**. Unanswered requests expire after two minutes.
New installations require a decision for each command. A host administrator
can enable unrestricted root windows for 15 minutes, or for 15 minutes and
one hour. A window is limited to the original SSH channel.

**Never include secrets in arguments or reasons.** Even a denied command
can reach chat history and notification previews. Enabling windows also
enables local storage of subsequent command arguments. Review [the privacy
and retention rules](SECURITY.md) before installation.

This is an experimental tool for a dedicated SSH account. Human admins
keep their existing login and sudo flow. Any SSH client can use the
restricted account named `codex-agent`. No global sudo plugin is installed.

> **A single approval can grant lasting root access.** Inspect arguments,
> programs and inputs before you approve. A maintenance window allows
> arbitrary further commands on that channel. Read [Security](SECURITY.md)
> before installing.

## Architecture

![An agent sends sudo id over SSH. A root dispatcher waits while an unprivileged reviewer requests a human decision through Eldstad. The host records the outcome and returns it over SSH.](docs/architecture.svg)

Follow a single `sudo id` request from the SSH client to the host and back.

1. **OpenSSH restricts the session.** The dedicated key logs in as
   `codex-agent`. A [forced command](hosts/force) passes the request as data
   to the only program this account may start through sudo, the
   [dispatcher](hosts/dispatch.py). The SSH channel stays open.
2. **The host asks for a decision.** The dispatcher checks the host and
   caller, resolves `id` and binds its arguments and reason to a fresh
   invocation. A separate process drops privileges to `agent-review` and
   uses the [Eldstad client](decisions.py) to post and poll over outbound
   HTTPS. The host needs no inbound approval endpoint.
3. **The dispatcher enforces the decision.** The reviewer checks the
   approver, request, message and expiry. It returns the grant through a
   private socket. The dispatcher checks the invocation digest, deadline,
   host policy and executable identity before running `id` as root. Denial,
   timeout, a mismatched reply or an unavailable service blocks execution.
4. **The original client gets the result.** Output and exit status travel
   back over SSH. The host records the decision and execution separately.

An optional [maintenance window](#maintenance) applies only to the
original maintenance channel. The reviewer checks Eldstad before each
later command. **End window** blocks further use at the next check.
It cannot stop a command already authorized.

## What ran?

An approval and a successful command are different events. Use the session
ID, unique invocation ID and command digest in the host journal to follow a request from decision
through execution. For example, an approved identity check and a denied
request leave different records.

| Decision | Events in the journal | Commands run |
| --- | --- | --- |
| Approved once | `approve` → `start` → `exit` (code 0) → `finished` | 1 |
| Denied | `deny` → `finished` | 0 |
| Timed out | `expired` → `finished` | 0 |

The journal contains metadata. Keep the Eldstad message for the arguments
of each individually presented request. Later commands under a window have
no individual message. Their argument vectors are in the protected host
ledger at `/var/log/agent-sudo/operations.jsonl`. A submitted request or a
launch attempt alone cannot establish that the command ran. See
[how to interpret incomplete records](SECURITY.md).

## Try it without credentials

From the repository root with Docker running, run either supported lab.
The build fetches packages. The test container has no external network,
published ports or host mounts. It creates a private TLS fixture, uses real
OpenSSH and sudo, substitutes the SSH service reload and shortens deadlines.
Never run the container's test.py on a real host.

```sh
python3 -m unittest -v test_settings test_privacy test_decisions
sh hosts/test.sh ubuntu:24.04
sh hosts/test.sh debian:13-slim
```

Look for `PASS lab-node`. Tests exercise installation and rollback,
wrong keys, host and actor mismatches, replay, denial, timeout, window
reuse, revocation, expiry, audit retention and service failure.

## Verify independence before installation

Run the agent in a separate worker environment. From that environment,
verify that it has only its dedicated key and cannot use human SSH keys,
a shared SSH agent, privileged service sockets, an admin console or the
approver’s browser, chat credentials or automation tools. Check the
effective SSH and sudo rules for the worker and any alternate routes.
Use a separate human session for recovery and a separately authenticated
device or profile for decisions. If you cannot establish that separation,
stop here. The installer requires `--confirm-isolation` as an operator
attestation. It cannot inspect or isolate your worker for you.

## Set up one host

1. Start on a disposable Debian 13 or Ubuntu 24.04 host. Use a standard
   systemd setup with the ssh service, OpenSSH, sudo, Python 3.11+, procps,
   CA certificates and a synchronized clock. Check the trusted SSH host key,
   verify human sudo, keep an independent admin session and console recovery
   available. Use the same network route for setup and worker connections.
   The installer checks the setup connection and loopback with `sshd -T`
   and requires `UseDNS no`. Review custom Match blocks and broad sudo
   grants independently. Other network routes are outside these checks.
2. Use an Eldstad deployment with incoming integrations and message
   decisions enabled (v0.1.84 contract). Create a private channel, limit
   membership, enable all-message notifications and create one incoming
   webhook per host. Obtain the intended approver's immutable Eldstad user
   UUID from the workspace administrator. Verify the account independently.
3. Use Python 3.11+ and OpenSSH. Create a separate Ed25519 key on the
   worker for each host. Transfer only its public key to the administrator
   and check its fingerprint independently. Replace the sample
   values below. The first argument must match the server's literal
   `hostname` output. Use a lowercase DNS name beginning with a letter.
   The Eldstad value is the exact HTTPS host with optional port.

```sh
# On the isolated worker
ssh-keygen -t ed25519 -f ~/.ssh/agent-node1

# On the administrator workstation after verifying the public key
python3 hosts/bootstrap.py node1 --confirm-isolation --address node1.example.org \
  --admin operator --public-key ~/.ssh/agent-node1.pub \
  --eldstad chat.example.org --actor "$ELDSTAD_USER_ID"
```

Enter the admin sudo password and paste the webhook URL only at the
appropriate hidden prompts. The installer creates locked codex-agent and
agent-review accounts, validates SSH and sudo settings, reloads SSH and
activates the restricted public key last. It refuses an existing installation.
The webhook credential stays on the server outside the checkout.

## Verify the first request

Check a fresh human login and sudo before closing the recovery session.
Load the dedicated key into your agent if passphrase protected.

```sh
ssh -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
  -o ControlPath=none -i ~/.ssh/agent-node1 codex-agent@node1.example.org \
  "sudo --reason 'Check effective identity' id"
```

Deny the first request. Expect status 126 with no identity output. Wait
at least three seconds between prompts, retry and approve once. Expect
`uid=0(root)`. Check the audit from the independent administrator account
with `sudo journalctl -t agent-sudo -n 40 -o cat --no-pager`. Verify
that a raw `id` without sudo is rejected and a different SSH key fails.

The forced command parses a single printable ASCII line into arguments.
Use absolute paths or commands in the fixed system PATH. No shell expansion,
pipes, interactive input, PTY, environment overrides or sudo flags are
supported beyond the optional agent-sudo `--reason` argument. Commands
run as root from / with empty stdin. Keep secrets out of the entire line.

## Maintenance

| Installer setting | Choices in maintenance mode |
| --- | --- |
| Default or `--max-window-minutes 0` | Approve once or deny |
| `--max-window-minutes 15` | Also allow 15 minutes |
| `--max-window-minutes 60` | Also allow 15 minutes or one hour |

Set the option at installation. The root-owned file
`/usr/local/lib/agent-sudo/max_window_minutes` holds the limit. Use a
fresh connection after changing policy. Individual SSH commands always
require their own decision. With windows disabled, space requests by at
least three seconds. The following immediate batch assumes a host with
timed grants enabled and an operator who selects a window.

```sh
printf '%s\n' "sudo --reason 'Check identities' id" 'sudo whoami' |
  ssh -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
    -o ControlPath=none -i ~/.ssh/agent-node1 codex-agent@node1.example.org maintenance
```

Choose **Root for 15 min** or **Root for 1 hour** only when you trust the entire
batch. Only the first command is displayed in advance. The host checks
Eldstad before each further command. **End window** blocks subsequent use
at the next check. A running command can continue. Closing the channel
ends the grant. A nonzero command exit ends the batch. If you choose
**Approve once**, the next line needs a fresh approval and is subject to
the three-second prompt limit.

## Remove

From the independent admin session run
`sudo /usr/local/lib/agent-sudo/remove.sh`. This disables the key and grant
first. Close active channels and retry if needed. If SSH configuration has
drifted, preserve unrelated edits, remove only the marked agent-sudo block,
validate with `sshd -t`, reload SSH and retry. Verify admin login, agent
refusal and `visudo -c`. Retain the protected audit archive under
`/var/lib/agent-sudo-audit.*` and retire the webhook and key. Removal
preserves the root ledger separately in `/var/log/agent-sudo/`.
