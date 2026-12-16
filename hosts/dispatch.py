#!/usr/bin/python3 -I
"""One process pair per SSH channel. No shared or reusable authorization tokens."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import syslog
import time
from uuid import UUID, uuid4

BASE = Path("/usr/local/lib/agent-sudo")
STATE = Path("/var/lib/agent-sudo")
sys.dont_write_bytecode = True
sys.path.insert(0, str(BASE))
from privacy import reject_sensitive, safe_label
from settings import report_mode

AGENT = (BASE/"agent_user").read_text()
ACTOR = (BASE/"actor").read_text()
PROVIDER = (BASE/"provider").read_text()
ORIGIN = (BASE/"endpoint").read_text()
REPORTS = report_mode(PROVIDER, (BASE/"eldstad_reports").read_text().strip())
CARD = REPORTS.startswith("card-")
ARGUMENTS = REPORTS in ("arguments", "card-arguments")
TTL = 120
WINDOWS = {"quarter": 900, "hour": 3600}
CHOICES = [("approve", "Approve once", "primary"), ("deny", "Deny", "danger"),
           ("quarter", "Root for 15 min", "default"), ("hour", "Root for 1 hour", "default")]
STOP = [("stop", "End window", "danger"), ("flag", "End and flag in audit", "default")]
ENV = dict(PATH="/usr/sbin:/usr/bin:/sbin:/bin", HOME="/root", USER="root",
           LOGNAME="root", LC_ALL="C")
LIMITS = {"0": 2, "15": 3, "60": 4}
LEDGER = Path("/var/log/agent-sudo")
REPLY = struct.Struct("!32sd16s16s16sB")
SOURCES = ("approve", "quarter", "hour", "window-use")


# Only the root parent sends status frames. Values outside process return
# codes distinguish successful exec and failure to launch.
STATUS = struct.Struct("!16si")
STARTED, LAUNCH_FAILED = 256, 257


def notify(sock, invocation, status, fields):
    try:
        sock.sendall(STATUS.pack(invocation.bytes, status))
    except OSError:
        # A lost reviewer cannot authorize any more work. Preserve this result.
        record(fields["host"], fields["session"], "report-error", invocation=str(invocation))


def choices(batch):
    cap = (BASE/"max_window_minutes").read_text().strip()
    return CHOICES[:LIMITS[cap] if batch else 2]


def ledger(event, **fields):
    try:
        write_entry(event, **fields)
    except OSError:
        record(fields["host"], fields["session"], "audit-error",
               invocation=fields["invocation"], failed_event=event)
        raise


def write_entry(event, **fields):
    """Only the privileged parent writes this file. Never send argv to syslog."""
    directory = os.open(LEDGER, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid or info.st_gid or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError()
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open("operations.jsonl", flags, 0o600, dir_fd=directory)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_gid
                    or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                raise PermissionError()
            fcntl.flock(fd, fcntl.LOCK_EX)
            data = (json.dumps(dict(time=time.time(), event=event, **fields)) + "\n").encode()
            if os.write(fd, data) != len(data):
                raise OSError()
            os.fsync(fd)
            os.fsync(directory)
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def parse(line):
    if not line.endswith(b"\n") or len(line) > 1600:
        raise ValueError()
    text = line[:-1].decode("ascii")
    reject_sensitive(text)
    args = shlex.split(text)
    if not args or args.pop(0) != "sudo":
        raise ValueError()
    reason = "Ad hoc server administration"
    if args[:1] == ["--reason"] and len(args) >= 3:
        reason = args[1].strip()
        args = args[2:]
    if not reason or len(reason) > 160 or not args or args[0].startswith("-"):
        raise ValueError()
    if "/" in args[0] and not args[0].startswith("/"):
        raise ValueError()
    executable = shutil.which(args[0], path=ENV["PATH"])
    if not executable:
        raise ValueError()
    lexical = Path(executable)
    if ".." in lexical.parts:
        raise ValueError()
    for part in (lexical, *lexical.parents):
        if part.lstat().st_uid or part.stat().st_mode & 0o022:
            raise ValueError()
    path = lexical.resolve(strict=True)
    for part in (path, *path.parents):
        info = part.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError()
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError()
    args[0] = executable
    reject_sensitive(reason, *args)
    reject_sensitive(str(path))
    packet = json.dumps(dict(reason=reason, argv=args, executable=str(path))).encode()
    if len(packet) > 1700:
        raise ValueError()
    return packet, args, path, identity(path)


def identity(path):
    info = path.stat()
    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size


def record(host, session, event, **fields):
    entry = json.dumps(dict(host=host, session=session, event=event, **fields))
    syslog.syslog(syslog.LOG_NOTICE, entry)
    return entry


def review(sock, host, session, batch):
    account = pwd.getpwnam("agent-review")
    os.setgroups([])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)
    os.chdir(STATE)
    from decisions import Decision, eldstad_hook, now, report
    route = dict(endpoint=ORIGIN, provider=PROVIDER)
    if REPORTS != "off":
        # A credential replacement must never redirect a live session to another channel.
        _, hook_id, _ = eldstad_hook(Path("webhook").read_text().strip(), ORIGIN)
        route["hook_id"] = hook_id
    window = None

    def audit(event, decision):
        entry = record(host, session, event, request=decision.key, message=decision.message,
                       actor=ACTOR, sha256=digest, time=time.time(),
                       invocation=str(invocation), grant=grant)
        with open("audit.jsonl", "a") as log:
            print(entry, file=log, flush=True)
            os.fsync(log.fileno())

    def report_timeout(*_):
        raise TimeoutError()

    def report_command():
        # Consume only status frames for the operation we just authorized.
        command = json.loads(packet)
        program = safe_label(command["executable"])
        for first in (True, False):
            frame = sock.recv(STATUS.size + 1)
            if not frame:
                return False
            key, status = STATUS.unpack(frame)
            if key != invocation.bytes:
                raise ValueError()
            if first and status == STARTED:
                stage, label = "start", "Started"
            elif first and status == LAUNCH_FAILED:
                stage, label = "launch-error", "Launch failed"
            elif not first and -127 <= status <= 255:
                stage = "exit"
                label = f"Exit {status}" if status >= 0 else f"Signal {-status}"
            else:
                raise ValueError()
            if CARD:
                if stage == "start":
                    text = shlex.join(command["argv"]) if ARGUMENTS else program
                    if len(text) > 2000:  # Quoting can expand beyond the event limit.
                        text = json.dumps(command["argv"])  # Packet is bounded to 1700 bytes.
                else:
                    text = label if stage == "exit" else f"{label} · {program}"
            else:
                text = f"{label} · {program} · {host} · {AGENT} → root"
                if status == STARTED and ARGUMENTS:
                    # Slack-compatible plain text still decodes HTML entities.
                    text += "\nargv " + json.dumps(command["argv"]).replace("&", "&amp;")
                text += f"\nApproved window · session {session} · invocation {invocation}"
            previous = signal.signal(signal.SIGALRM, report_timeout)
            try:
                signal.alarm(8)
                try:
                    if CARD:
                        window.event(invocation, stage, text)
                    else:
                        report(ORIGIN, hook_id, text, f"{invocation}:{stage}")
                finally:
                    signal.alarm(0)
            except Exception:
                # Do not log exceptions that might contain the secret webhook path.
                audit("report-error", window)
            finally:
                signal.signal(signal.SIGALRM, previous)
            if status != STARTED:
                return True

    grant = None
    while envelope := sock.recv(2048):
        invocation = UUID(bytes=envelope[:16])
        packet = envelope[16:]
        signal.alarm(TTL + 8)
        digest = hashlib.sha256(packet).hexdigest()
        if window:
            if not window.active() or choice not in {c[0] for c in choices(batch)}:
                audit("expired", window)
                return
            action = window.read()
            if action is not None:
                audit(action, window)
                return
            audit("window-use", window)
            approval = window
            source = "window-use"
        else:
            fence = chr(96) * 3
            body = packet.decode().replace(chr(96), r"\u0060")
            offered = choices(batch)
            notice = ("Timed access grants unrestricted root in this SSH channel. "
                      "Later command arguments are logged locally.\n" if len(offered) > 2 else "")
            if len(offered) > 2 and REPORTS != "off":
                detail = "program and arguments" if ARGUMENTS else "program"
                notice += f"Eldstad will show the {detail} and exit status for each command.\n"
            prompt = (f"**{host}** · {AGENT} → root (uid 0)\n{notice}"
                      f"{fence}\n{body}\n{fence}")
            approval = Decision(ACTOR, "Sudo request", prompt, offered, TTL, **route)
            grant = approval.key
            with open("pending.lock", "a+") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                lock.seek(0)
                if time.time() - float(lock.read() or "0") < 3:
                    return
                lock.seek(0)
                lock.truncate()
                lock.write(str(time.time()))
                lock.flush()
                audit("requested", approval)
                try:
                    choice = approval.read("POST")
                    audit("bound", approval)
                    while choice is None:
                        time.sleep(1)
                        choice = approval.read()
                    audit(choice, approval)
                    source = choice
                    if choice in WINDOWS:
                        duration = WINDOWS[choice]
                        controls = "End to block the next command. Flags are logged on next use."
                        if not CARD:
                            controls = f"{host} · {AGENT} → root · session {session}\n" + controls
                        window = Decision(ACTOR, "Maintenance window", controls, STOP, duration,
                                          until=approval.decided_at + duration, **route)
                        audit("opening", window)
                        initial = (window.open_live(approval, choice) if CARD
                                   else window.read("POST"))
                        if initial is not None:
                            return
                        audit("opened", window)
                    elif choice != "approve":
                        return
                except Exception:
                    audit("error" if approval.active() else "expired", approval)
                    (window or approval).cancel()
                    raise
        if not approval.active() or (window and not window.active()):
            return
        deadline = min(now()+2, approval.deadline, window.deadline if window else approval.deadline)
        sock.sendall(REPLY.pack(hashlib.sha256(envelope).digest(), deadline,
                                UUID(approval.key).bytes, UUID(approval.message).bytes,
                                UUID(grant).bytes, SOURCES.index(source)))
        signal.alarm(0)
        if window and REPORTS != "off" and not report_command():
            break
    if window:
        window.cancel()
        audit("closed", window)


def main():
    if (len(sys.argv) != 1 or os.getuid() != 0 or os.geteuid() != 0
            or os.environ.get("SUDO_USER") != AGENT
            or os.environ.get("SUDO_UID") != str(pwd.getpwnam(AGENT).pw_uid)):
        return 126
    os.environ.clear()
    os.umask(0o077)
    os.chdir("/")
    host = (BASE/"host").read_text().strip()
    if host != socket.gethostname():
        return 126
    # A single-shot request never offers a window. The protocol is fixed
    # before the first approval and cannot change mid-session.
    signal.alarm(120)
    first = sys.stdin.buffer.readline(1601)
    signal.alarm(0)
    batch = first != b"single\n"
    if batch and not first.startswith(b"sudo "):
        return 126
    session = str(uuid4())
    syslog.openlog("agent-sudo", facility=syslog.LOG_AUTHPRIV)
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    pid = os.fork()
    if not pid:
        parent.close()
        try:
            with open(os.devnull, "rb") as null:
                os.dup2(null.fileno(), 0)
            review(child, host, session, batch)
        finally:
            os._exit(0)
    child.close()
    parent.settimeout(TTL + 10)
    completed = 0
    active_grant = None
    try:
        while True:
            signal.alarm(3600)
            line = first if batch and not completed else sys.stdin.buffer.readline(1601)
            signal.alarm(0)
            if not line:
                return 0 if completed else 126
            packet, argv, path, expected = parse(line)
            invocation = uuid4()
            envelope = invocation.bytes + packet
            fields = dict(host=host, session=session, invocation=str(invocation),
                          sha256=hashlib.sha256(packet).hexdigest(), actor=ACTOR,
                          caller=AGENT, target_uid=0, program=safe_label(path))
            ledger("submitted", **fields)
            parent.sendall(envelope)
            response = parent.recv(REPLY.size + 1)
            if len(response) != REPLY.size:
                ledger("not-authorized", **fields)
                return 126
            binding, deadline, request, message, grant, index = REPLY.unpack(response)
            source = SOURCES[index]
            if (binding != hashlib.sha256(envelope).digest()
                    or not time.clock_gettime(time.CLOCK_BOOTTIME) < deadline):
                ledger("invalid-authorization", **fields)
                return 126
            fields.update(source=source, request=str(UUID(bytes=request)),
                          message=str(UUID(bytes=message)), grant=str(UUID(bytes=grant)))
            # Recheck the root policy after polling, including previously opened windows.
            if source == "window-use":
                if not active_grant or grant != active_grant[0]:
                    ledger("invalid-authorization", **fields)
                    return 126
                permission = active_grant[1]
            else:
                permission = source
                if grant != request:
                    ledger("invalid-authorization", **fields)
                    return 126
            if permission not in {c[0] for c in choices(batch)}:
                ledger("policy-refused", **fields)
                return 126
            if source in WINDOWS:
                active_grant = (grant, source)
            details = dict(executable=str(path), identity=expected)
            if source == "window-use":
                details["argv"] = argv
            ledger("attempt", **fields, **details)
            if (identity(path) != expected or Path(argv[0]).resolve(strict=True) != path
                    or not time.clock_gettime(time.CLOCK_BOOTTIME) < deadline):
                ledger("cancelled", **fields)
                return 126
            reporting = REPORTS != "off" and active_grant is not None
            record(**fields, event="start")
            try:
                result = subprocess.Popen(argv, executable=path, env=ENV, stdin=subprocess.DEVNULL,
                                          cwd="/", close_fds=True)
            except OSError as exc:
                record(**fields, event="launch-error", errno=exc.errno)
                ledger("launch-error", **fields, errno=exc.errno)
                if reporting:
                    notify(parent, invocation, LAUNCH_FAILED, fields)
                return 126
            if reporting:
                notify(parent, invocation, STARTED, fields)
            result.wait()
            completed += 1
            record(**fields, event="exit", code=result.returncode)
            ledger("exit", **fields, code=result.returncode)
            if reporting:
                notify(parent, invocation, result.returncode, fields)
            if not batch or result.returncode:
                return result.returncode if result.returncode >= 0 else 128-result.returncode
    finally:
        parent.close()
        os.waitpid(pid, 0)
        record(host, session, "finished", completed=completed)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit(126)
