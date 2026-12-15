#!/usr/bin/python3 -I
"""One process pair per SSH channel. No shared or reusable authorization tokens."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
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
from uuid import uuid4

BASE = Path("/usr/local/lib/agent-sudo")
STATE = Path("/var/lib/agent-sudo")
ACTOR = (BASE/"actor").read_text()
ORIGIN = (BASE/"endpoint").read_text()
TTL = 120
WINDOWS = {"quarter": 900, "hour": 3600}
CHOICES = [("approve", "Approve once", "primary"), ("deny", "Deny", "danger"),
           ("quarter", "Allow 15 min", "default"), ("hour", "Allow 1 hour", "default")]
STOP = [("stop", "End window", "danger"), ("flag", "End and flag in audit", "default")]
ENV = dict(PATH="/usr/sbin:/usr/bin:/sbin:/bin", HOME="/root", USER="root",
           LOGNAME="root", LC_ALL="C")
SENSITIVE = re.compile(r"password|passwd|secret|token|credential|authorization|bearer|"
                       r"api[-_]?key|private[-_ ]?key|://|[A-Za-z0-9_+=/-]{48,}", re.I)


def parse(line):
    if not line.endswith(b"\n") or len(line) > 1600:
        raise ValueError()
    text = line[:-1].decode("ascii")
    if not text.isprintable() or SENSITIVE.search(text):
        raise ValueError()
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
    if SENSITIVE.search(" ".join([reason, *args])):
        raise ValueError()
    packet = json.dumps(dict(reason=reason, argv=args, executable=str(path))).encode()
    if len(packet) > 1700 or SENSITIVE.search(str(path)):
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
    sys.path.insert(0, str(BASE))
    from decisions import Decision, now
    route = dict(endpoint=ORIGIN)
    window = None

    def audit(event, decision):
        entry = record(host, session, event, request=decision.key, message=decision.message,
                       actor=ACTOR, sha256=digest, time=time.time())
        with open("audit.jsonl", "a") as log:
            print(entry, file=log, flush=True)
            os.fsync(log.fileno())

    while packet := sock.recv(2048):
        signal.alarm(TTL + 8)
        digest = hashlib.sha256(packet).hexdigest()
        if window:
            if not window.active():
                audit("expired", window)
                return
            action = window.read()
            if action is not None:
                audit(action, window)
                return
            audit("window-use", window)
            approval = window
        else:
            fence = chr(96) * 3
            body = packet.decode().replace(chr(96), r"\u0060")
            notice = "Timed access allows any further command in this SSH channel.\n" if batch else ""
            prompt = (f"**{host}** · codex-agent → root (uid 0)\n{notice}"
                      f"{fence}\n{body}\n{fence}")
            approval = Decision(ACTOR, "Sudo request", prompt, CHOICES if batch else CHOICES[:2], TTL, **route)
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
                    if choice in WINDOWS:
                        duration = WINDOWS[choice]
                        window = Decision(ACTOR, "Maintenance window",
                                          f"{host} · codex-agent → root · session {session}\n"
                                          "End to block the next command. Flags are logged on next use.",
                                          STOP, duration, until=approval.decided_at + duration,
                                          **route)
                        audit("opening", window)
                        if window.read("POST") is not None:
                            return
                        audit("opened", window)
                    elif choice != "approve":
                        return
                except Exception:
                    audit("error" if approval.active() else "expired", approval)
                    approval.cancel()
                    raise
        if not approval.active() or (window and not window.active()):
            return
        deadline = min(now()+2, approval.deadline, window.deadline if window else approval.deadline)
        sock.sendall(hashlib.sha256(packet).digest() + struct.pack("!d", deadline))
        signal.alarm(0)
    if window:
        window.cancel()
        audit("closed", window)


def main():
    if (len(sys.argv) != 1 or os.getuid() != 0 or os.geteuid() != 0
            or os.environ.get("SUDO_USER") != "codex-agent"
            or os.environ.get("SUDO_UID") != str(pwd.getpwnam("codex-agent").pw_uid)):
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
    try:
        while True:
            signal.alarm(3600)
            line = first if batch and not completed else sys.stdin.buffer.readline(1601)
            signal.alarm(0)
            if not line:
                return 0 if completed else 126
            packet, argv, path, expected = parse(line)
            digest = hashlib.sha256(packet)
            parent.sendall(packet)
            response = parent.recv(41)
            if (len(response) != 40 or response[:32] != digest.digest()
                    or not time.clock_gettime(time.CLOCK_BOOTTIME) < struct.unpack("!d", response[32:])[0]):
                return 126
            if identity(path) != expected or Path(argv[0]).resolve(strict=True) != path:
                return 126
            record(host, session, "start", sha256=digest.hexdigest())
            result = subprocess.run(argv, executable=path, env=ENV, stdin=subprocess.DEVNULL, cwd="/", close_fds=True)
            completed += 1
            record(host, session, "exit", sha256=digest.hexdigest(), code=result.returncode)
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
