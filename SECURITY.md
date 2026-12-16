# Security boundary

The dedicated SSH key can request elevation. Keep the agent isolated from
admin credentials, service sockets, writable privileged scripts and other
root-equivalent access. Review effective sshd and sudo policies for the
actual source network. The installer compares human SSH settings and checks agent restrictions
on the setup route and loopback. It also performs limited sudo probes. It cannot certify every local or directory-based policy.

The root-owned forced command invokes one no-argument sudo dispatcher.
A separate reviewer drops privileges before contacting the provider. Each SSH
channel has a private process pair. The reviewer binds a fresh request,
message, actor and expiry to the operation, then returns its digest with
a short deadline. The dispatcher checks the digest and executable identity
before running the argument vector. Service failure blocks new decisions
and window reuse. Trust extends to the host, TLS trust store, chosen provider,
approver account and devices. For Discord this includes the relay,
reverse proxy, application keys and private channel administrators.
A worker that can access those credentials or the approver’s session
can defeat approval separation. Keep human and agent identities separate.

Each installation accepts exactly one provider. The Discord relay checks
signed interactions against the pinned application, guild, channel,
approver, original bot message, displayed text and button choices.
It holds short-lived decisions in memory. A restart invalidates pending
requests and window controls. An undelivered stop click cannot revoke
access. Check for confirmation and use independent recovery access if
needed. See [Discord operations](docs/discord.md#operation-and-recovery).

Approve only operations you understand. The request reason is untrusted.
Arguments do not describe the contents of files, subprocesses or interpreter
input. An approved command can change the machine permanently, including
the approval mechanism. A window covers every further command in the same
channel until it ends. Revocation cannot recall a command already authorized.

Command text appears in channel history, notification previews and possibly
SSH logs. Pattern checks cannot reliably detect sensitive data. Use
host-managed credentials. Protect and rotate the provider secret like a password.
Keep credentials, logs, private keys and real deployment settings out of Git.

## Privacy and rotation

Live window reports are optional and specific to Eldstad. Decision requests
and live cards use a bearer header. A card binds a fresh window request ID
to the original message ID and recorded choice. Each command has a fresh
event ID matching its local invocation. Event acknowledgments never authorize
a command. The reviewer polls the window by its own request ID before reuse.

Separate-message modes use the incoming webhook, which carries its secret
**in the URL path**. Before enabling separate messages,
exclude or redact the path at every proxy, access log and tracing system.
The client pins the HTTPS origin and webhook ID for the session, refuses
redirects and discards error bodies. Drain active sessions before changing
the integration or channel membership.

In `program` and `card-program` modes, chat recipients can see executable basenames, host,
agent, target, results and correlation metadata. In `arguments`
and `card-arguments` modes they can also see every screened argument at launch, including
later commands that nobody reviewed individually. These messages can
reach push notifications and backups. Never put secrets in command lines.
Use the protected host ledger to investigate incomplete or spoofed chat
reports. A reporting failure grants no authority.

Treat the private channel and all its viewers as recipients of individually
reviewed arguments and reasons. Use a dedicated provider credential per host, minimize
channel membership, hide notification previews, and set retention for chat
and backups. Screening runs on submitted text, parsed fields and the resolved
path. It may decline benign commands and cannot reliably recognize secrets.
Never retry by disguising sensitive values. Use credentials managed on the
host. Treat the command output returned to the worker as sensitive too.

For suspected disclosure, stop the worker and revoke the webhook in Eldstad
or stop the Discord relay and rotate both its secret and bot token.
From independent recovery access, end active connections, investigate any
executed work, and rotate exposed credentials. Reprovision with a fresh
provider credential through the hidden installer prompt after removal. Rotate the key
if necessary. Verify both denial and approval before resuming automation.

## Reading the audit trail

- The journal tag `agent-sudo` carries decision and execution metadata.
  The reviewer also records decisions in `/var/lib/agent-sudo/audit.jsonl`.
  The configured actor identifies the expected approver. A pending request
  or timeout does not imply the actor took an action.
- The root dispatcher appends to `/var/log/agent-sudo/operations.jsonl`
  (root-only 0600 in a root-only 0700 directory). Match `session` and
  `invocation` across streams. Identical commands have distinct invocation
  IDs. The digest covers the resolved operation including the reason.
  `request` and `message` identify the decision or window control.
  `grant` links window use to the originating approval request.
- An attempt records the resolved executable, file identity, decision
  source and target. Only follow-up attempts under a window store the
  screened argument vector in plaintext in this protected file. They
  omit the reason. Keep windows disabled if that storage is unacceptable.
  Credentials that escape screening could be retained. Do not copy raw
  records into chat, ordinary logs or bug reports.
- `submitted` means the request reached the dispatcher. Parsing failures
  before that point are not ledger entries. `not-authorized` means no
  usable grant was returned. Check the decision log for the cause.
  `attempt` precedes final checks. `cancelled` means those checks blocked
  execution. `start` marks a launch attempt. `launch-error` records a
  failed launch. `exit` records the return code, including nonzero exits.
  Missing outcomes are unknown. Never infer success or retry solely from
  SSH status 126.
- A failed pre-execution ledger write prevents dispatch. A failure after
  execution stops the batch and cannot undo the command. Check the journal
  for `audit-error`. Monitor free space. Rotate by renaming the ledger
  between sessions and secure the archives. The next write creates a new
  0600 file. Set a deletion schedule for archives, backups and removed
  installations. Local records are mutable by root. For independent
  retention ship only the required fields to an independently protected
  destination. This tool provides no off-host integrity guarantee.

## Reporting security concerns

Use a private report to the maintainer. If GitHub private vulnerability
reporting is enabled, use the repository Security tab. Keep sensitive
details out of public issues. Include the revision, operating system,
expected behavior and a sanitized description of what you observed.
