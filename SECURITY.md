# Security boundary

The dedicated SSH key can request elevation. Keep the agent isolated from
admin credentials, service sockets, writable privileged scripts and other
root-equivalent access. Review effective sshd and sudo policies for the
actual source network. The installer checks a loopback context and a few
sudo probes. It cannot certify every local or directory-based policy.

The root-owned forced command invokes one no-argument sudo dispatcher.
A separate reviewer drops privileges before calling Eldstad. Each SSH
channel has a private process pair. The reviewer binds a fresh request,
message, actor and expiry to the operation, then returns its digest with
a short deadline. The dispatcher checks the digest and executable identity
before running the argument vector. Service failure blocks new decisions
and window reuse. The host, TLS trust store, Eldstad service, approver
account and devices are all trusted.

Approve only operations you understand. The request reason is untrusted.
Arguments do not describe the contents of files, subprocesses or interpreter
input. An approved command can change the machine permanently, including
the approval mechanism. A window covers every further command in the same
channel until it ends. Revocation cannot recall a command already authorized.

Command text appears in Eldstad history, notification previews and possibly
SSH logs. Pattern checks cannot reliably detect sensitive data. Use
host-managed credentials. Protect and rotate the webhook like a password.
Keep credentials, logs, private keys and real deployment settings out of Git.

The system journal records execution events and digests. The reviewer
also writes decision metadata to /var/lib/agent-sudo/audit.jsonl. Neither
is tamper-proof against root. Configure retention and independent log
shipping according to your requirements. In an incident use a separate
admin connection, disable access, review running processes and investigate
persistent changes before trusting the host again.
