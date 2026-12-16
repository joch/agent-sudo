# agent-sudo

Human approval and an audit trail for AI agents running sudo commands over SSH.

When an agent requests root access, the original SSH connection waits.
Review the host, target user, executable, arguments and reason in a private
[Eldstad](https://eldstad.cloud/) or [Discord](docs/discord.md) channel on desktop or mobile. Choose
**Approve once** or **Deny**. Unanswered requests expire after two minutes.
New installations require a decision for each command. A host administrator
can enable unrestricted root windows for 15 minutes, or for 15 minutes and
one hour. A window is limited to the original SSH channel.

<img src="docs/eldstad-single.png" width="414" alt="Eldstad asks whether to approve or deny a single request to run /usr/bin/id as root on node1.">

*Eldstad at mobile width with fictional data. [See the maintenance controls](#maintenance).*

**Never include secrets in arguments or reasons.** Even a denied command
can reach chat history and notification previews. Enabling windows also
enables local storage of subsequent command arguments. Review [the privacy
and retention rules](SECURITY.md) before installation.

This is an experimental tool for a dedicated SSH account. Human admins
keep their existing login and sudo flow. Any SSH client can use the
restricted account. New installations default to `agent`. Use
`--agent-user codex-agent` to keep the previous name or choose another
dedicated account. Existing hosts keep their installed name and provider.

> **A single approval can grant lasting root access.** Inspect arguments,
> programs and inputs before you approve. A maintenance window allows
> arbitrary further commands on that channel. Read [Security](SECURITY.md)
> before installing.

## Choose an approval provider

| Provider | Installer option | Where the decision lives |
| --- | --- | --- |
| Eldstad | `--eldstad chat.example.org` | Eldstad stores the decision and serves it to the host. |
| Discord | `--discord-relay approvals.example.org` | A [separate relay](docs/discord.md) verifies signed button clicks and holds decisions in memory. |

**Testing status.** Eldstad approvals have been exercised on live hosts.
Discord support is experimental. The Ubuntu and Debian labs use real SSH
and sudo with a simulated Discord API and signed button clicks. We have
yet to verify the relay with a live Discord application.

Select one provider per installation. Both use the same host policy,
deadlines, audit records and SSH channel. Discord requires an application
with a public HTTPS interaction endpoint on the relay. The target host
only makes outbound HTTPS requests. There is no automatic failover.

## Architecture

**The host uses standard OpenSSH and sudo.** There is no sudo plugin,
background agent-sudo service or inbound approval endpoint.

![The host posts a request to the chosen provider and polls while SSH waits. The approver taps Approve once. The provider saves the decision. The next poll returns it and the host runs id once.](docs/architecture.svg)

### What runs on the host?

OpenSSH applies `ForceCommand` to the configured account. The [entry script](hosts/force)
passes the requested command as data over standard input. The account’s
`sudoers` rule permits just this passwordless invocation of the dispatcher
with no arguments. The script runs the following command.

```sh
/usr/bin/sudo -n -- /usr/local/lib/agent-sudo/dispatch.py
```

Each SSH channel gets two Python processes connected by a private Unix socket.

- The **root [dispatcher](hosts/dispatch.py)** checks the caller and host,
  resolves the executable and binds the command, arguments and reason to a
  fresh invocation. It waits for authorization before running the command.
- The **reviewer** drops privileges to `agent-review` before using the
  [decision client](decisions.py). It posts the request and polls over
  outbound HTTPS. Both processes exit when the session finishes.

### What happens when you tap Approve once?

1. The provider stores a `pending` request. The reviewer polls about once a
   second while the original SSH client waits.
2. The provider verifies the approver and saves the choice, actor ID and
   decision time. The request becomes `resolved`. **Reading the decision
   leaves it stored.** A repeated read returns the same choice while the
   record is available.
3. The reviewer checks the request, message, approver, choice and expiry.
   The dispatcher checks the invocation digest, deadline, host policy and
   executable identity. A one-time approval applies only to that invocation.
4. For an approved `sudo id`, the dispatcher runs `id` as root, records the
   outcome locally and returns output and exit status over the original
   SSH connection. Denial, timeout, a mismatched reply or a failed poll
   blocks execution.

An optional [maintenance window](#maintenance) applies only to the
original maintenance channel. The reviewer checks the provider before each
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

The journal contains metadata. Keep the channel message for the arguments
of each individually presented request. By default, later commands under
a window have no individual message. Their argument vectors are in the protected host
ledger at `/var/log/agent-sudo/operations.jsonl`. A submitted request or a
launch attempt alone cannot establish that the command ran. See
[how to interpret incomplete records](SECURITY.md).

### Live maintenance reports in Eldstad

On an Eldstad server with live cards, add
`--max-window-minutes 15 --eldstad-reports card-program` to the install
command. The original request keeps its text and recorded choice. A timed
approval adds **End window** and **End and flag** controls to that message.
Each command gets one row, updated from running to its outcome. Closing
the SSH batch shows **Window closed**. A manual stop or expiry has its own
status. Ending the window blocks the next command and leaves running
processes alone.

Card modes require the live decision API (`/decisions/{id}/live` and
`/decisions/{id}/events`). If the window cannot attach to the same message,
the host refuses the timed grant before execution. There is no automatic
fallback. On older servers select a separate-message mode explicitly.
**Before using separate messages, redact the entire incoming webhook path
in access logs and traces** because it contains the webhook secret.
See [Privacy and rotation](SECURITY.md#privacy-and-rotation).

| `--eldstad-reports` | What appears in the channel |
| --- | --- |
| `off` (default) | Approval requests and window controls only |
| `card-program` | Live card with screened executable basenames and results |
| `card-arguments` | Live card with screened commands and arguments, shell-quoted or JSON for long lines |
| `program` | Separate start and outcome messages with a screened executable basename |
| `arguments` | The same reports, plus the screened argument array at start |

In separate-message mode, after you choose **Root for 15 min**, a batch of `sudo id`
and `sudo whoami` produces four informational messages. Each also includes
the session and invocation IDs for matching the host ledger.

```text
Started · id · node1 · agent → root
Exit 0 · id · node1 · agent → root
Started · whoami · node1 · agent → root
Exit 0 · whoami · node1 · agent → root
```

Only commands covered by a timed grant produce reports, including the
first command. A failed launch produces only **Launch failed**. A process
terminated by a signal reports its signal number. Reports never include
command output or the request reason. **Approve once**, refusals and
Discord sessions do not produce these messages.

Delivery is best effort. The reviewer sends each report once, in order,
before checking the next command. Slow delivery can delay the next check.
A delivery error records `report-error` locally and does not change the
command’s exit status. Missing reports do not prove a command did or did
not run. The next command still requires a successful window check.

On installations with this feature, the root-owned file
`/usr/local/lib/agent-sudo/eldstad_reports` selects the mode for new
SSH connections. Set it to `off` to stop reporting in new sessions.

## Try it without credentials

From the repository root with Docker running, run either supported lab.
The build fetches packages. The test container has no external network,
published ports or host mounts. It creates a private TLS fixture, uses real
OpenSSH and sudo, substitutes the SSH service reload and shortens deadlines.
Never run the container's test.py on a real host.

```sh
python3 -m unittest -v test_settings test_privacy test_decisions
# Optional relay tests in an isolated virtual environment
python3 -m pip install -r requirements-discord.txt
python3 -m unittest -v test_discord_relay
sh hosts/test.sh ubuntu:24.04
sh hosts/test.sh debian:13-slim
```

Look for `PASS lab-node` and `PASS Discord SSH`. The lab reinstalls with a
custom username and exercises the relay using signed local interactions. Tests exercise installation and rollback,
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
2. For Discord, follow the [relay setup](docs/discord.md) and use its
   installer example after preparing the key. For Eldstad, use a deployment
   with incoming integrations and message
   decisions enabled (v0.1.84 contract). Create a private channel, limit
   membership, enable all-message notifications and create one incoming
   webhook per host. Obtain the intended approver's immutable Eldstad user
   UUID from the workspace administrator. Verify the account independently.
3. Use Python 3.11+ and OpenSSH. Create a separate Ed25519 key on the
   worker for each host. Transfer only its public key to the administrator
   and check its fingerprint independently. Replace the sample
   values below. The first argument must match the server's literal
   `hostname` output. Use a lowercase DNS name beginning with a letter.
   The provider value is the exact HTTPS host with optional port.

```sh
# On the isolated worker
ssh-keygen -t ed25519 -f ~/.ssh/agent-node1

# On the administrator workstation after verifying the public key
python3 hosts/bootstrap.py node1 --confirm-isolation --address node1.example.org \
  --admin operator --public-key ~/.ssh/agent-node1.pub \
  --eldstad chat.example.org --actor "$ELDSTAD_USER_ID"
```

The agent username must start with a lowercase ASCII letter, contain only
lowercase letters, digits, hyphens or underscores and fit in 32 characters.
Use a fresh name distinct from the administrator and `agent-review`.
Existing users and groups are never adopted. To change the installed
name or provider, use [removal](#remove) and reinstall from the independent
admin session. Keep the old setup available for recovery until tested.

Enter the admin sudo password and paste the webhook URL or relay secret
only at the appropriate hidden prompts. The installer locks passwords for the
selected account and `agent-review`, validates SSH and sudo settings, reloads SSH and
activates the restricted public key last. It refuses an existing installation.
The provider credential stays on the server outside the checkout.

## Verify the first request

Check a fresh human login and sudo before closing the recovery session.
Replace `agent` in the SSH examples if you chose a custom name.
Load the dedicated key into your agent if passphrase protected.

```sh
ssh -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
  -o ControlPath=none -i ~/.ssh/agent-node1 agent@node1.example.org \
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
    -o ControlPath=none -i ~/.ssh/agent-node1 agent@node1.example.org maintenance
```

Choose **Root for 15 min** or **Root for 1 hour** only when you trust the entire
batch. Only the first command is displayed in advance. The host checks
the provider before each further command. **End window** blocks subsequent use
at the next check. A running command can continue. Closing the channel
ends the grant. A nonzero command exit ends the batch. If you choose
**Approve once**, the next line needs a fresh approval and is subject to
the three-second prompt limit.

### Maintenance in Eldstad

With both durations enabled, the approver can still choose **Approve once**
to authorize only the displayed command.

<img src="docs/eldstad-batch.png" width="414" alt="An uptime request with Approve once, Deny, Root for 15 min and Root for 1 hour buttons.">

After a timed approval, a second message lets the approver end that
window early. **End and flag in audit** also flags the session when
the host next checks the window.

<img src="docs/eldstad-stop.png" width="414" alt="A 15-minute maintenance window with End window and End and flag in audit controls.">

## Remove

From the independent admin session run
`sudo /usr/local/lib/agent-sudo/remove.sh`. This disables the key and grant
first. Close active channels and retry if needed. If SSH configuration has
drifted, preserve unrelated edits, remove only the marked agent-sudo block,
validate with `sshd -t`, reload SSH and retry. Verify admin login, agent
refusal and `visudo -c`. Retain the protected audit archive under
`/var/lib/agent-sudo-audit.*` and retire the provider credential and key. Removal
preserves the root ledger separately in `/var/log/agent-sudo/`.
