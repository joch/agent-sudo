"""Disposable SSH, sudo and TLS contract test."""
import json
import os
import sys
import pty
import signal
from pathlib import Path
import secrets
import ssl
import subprocess as sp
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from uuid import UUID, uuid4

sys.path.insert(0, "/fixture")
from decisions import iso
import socket
host = socket.gethostname()

if not __debug__ or not Path("/.dockerenv").exists() or Path.cwd() != Path("/fixture"):
    raise SystemExit(1)
run = sp.run
run("""set -eu
mkdir -p /run/sshd
printf '#!/bin/sh\\n[ "$*" = "reload ssh" ]\\n' > /usr/bin/systemctl
chmod +x /usr/bin/systemctl
dpkg-query -W sudo openssh-server python3
ssh-keygen -A
echo "127.0.0.1 $(hostname)" >> /etc/hosts
ssh-keygen -q -t ed25519 -N '' -f agent
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout key.pem -out /usr/local/share/ca-certificates/agent.crt
update-ca-certificates >/dev/null
""", shell=True, check=True)
secret = secrets.token_urlsafe(32)
hook = str(uuid4())
actor = str(uuid4())
approver = str(uuid4())
url = f"https://localhost:9443/api/hooks/incoming/{hook}/{secret}"
sys.path.insert(0, "/fixture/hosts")
from bootstrap import bundle


provider = "eldstad"
agent = os.environ.get("AGENT_SUDO_TEST_USER", "agent")


def install(value, *, collision=False):
    cmd = bundle(Path("agent.pub").read_text(), host, "root", "localhost:9443", approver, agent_user=agent, provider=provider)
    pid, fd = pty.fork()
    if not pid:
        os.execv("/usr/bin/python3", ["python3", "-I", "-c", cmd, "127.0.0.1 45000 127.0.0.1 22"])
    signal.alarm(20)
    output = b""
    sent = False
    try:
        while True:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            output += chunk
            if not sent and b"(hidden): " in output:
                os.write(fd, (value+"\n").encode())
                sent = True
    finally:
        os.close(fd)
    result = os.waitpid(pid, 0)[1]
    signal.alarm(0)
    assert secret.encode() not in output
    if collision:
        assert result and not sent and b"already present" in output.lower()
        return result
    if not sent or (value == url and result):
        print(output[-900:])
    assert sent
    return result



config = Path("/etc/ssh/sshd_config")
before = config.read_bytes()
base = Path("/usr/local/lib/agent-sudo")
state = Path("/var/lib/agent-sudo")
# An existing account, group or home must survive refused provisioning.
home = Path("/var/lib/agent-sudo-user")
home.mkdir()
install(url, collision=True)
home.rmdir()
run(["groupadd", agent], check=True)
install(url, collision=True)
run(["groupdel", agent], check=True)
run(["useradd", "-M", "-N", "-g", "nogroup", agent], check=True)
install(url, collision=True)
run(["userdel", agent], check=True)
assert install(url.replace("localhost:", "other.invalid:")) != 0
assert not base.exists() and not state.exists() and config.read_bytes() == before
assert install(url) == 0
assert (base/"agent_user").read_text() == agent
assert run(["runuser", "-u", agent, "--", "test", "-r", str(state/"webhook")]).returncode == 1
assert run(["sudo", "-l", "-U", agent, "/usr/bin/id"]).returncode != 0
run(["/usr/sbin/sshd", "-o", "ListenAddress=127.0.0.1"], check=True)
source = base/"dispatch.py"
source.write_text(source.read_text()
                  .replace("TTL = 120", "TTL = 3").replace(' < 3:', ' < 0:')
                  .replace('"quarter": 900', '"quarter": 3'))


seen = []
records = {}
offers = []
reports = []
cards = {}
card_events = []
closed_cards = []
unsupported = False
reject_reports = False
report_done = threading.Event()
release = Path("/fixture/started")


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.command == "POST" and self.path == f"/api/hooks/incoming/{hook}/{secret}":
            assert "Authorization" not in self.headers
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            text = body["text"]
            assert body == {"text": text, "mrkdwn": False} and secret not in text
            invocation, stage = self.headers["Idempotency-Key"].split(":")
            assert invocation in text and stage in ("start", "exit", "launch-error")
            assert host in text and agent in text and "root" in text
            reports.append(text)
            if "fixture-block" in text and "Started" in text:
                release.touch()  # The command cannot finish before its start is reported.
            self.send_response(503 if reject_reports else 200)
            self.end_headers()
            self.wfile.write(b"unavailable" if reject_reports else b"ok")
            if "Exit " in text:
                report_done.set()
            return
        assert self.headers["Authorization"] == "Bearer " + secret
        prefix = f"/api/integrations/{hook}/decisions"
        if self.command == "POST":
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path.endswith("/events"):
                child = self.path.split("/")[-2]
                assert child in cards and child not in closed_cards
                assert self.path == f"{prefix}/{child}/events"
                assert set(body) == {"eventId", "stage", "text"}
                assert str(UUID(body["eventId"])) == body["eventId"]
                assert secret not in str(body)
                card_events.append((child, body))
                self.send_response(503 if reject_reports else 200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')
                return
            key = body["requestId"]
            message = str(uuid4())
            if self.path.endswith("/live"):
                parent = self.path.split("/")[-2]
                assert self.path == f"{prefix}/{parent}/live"
                assert parent == seen[-1] and parent != key
                assert records[parent]["choiceId"] == body["parentChoiceId"] == "quarter"
                if unsupported:
                    self.send_response(404)
                    self.end_headers()
                    return
                cards[key] = parent
                message = records[parent]["messageId"]
            else:
                assert self.path == prefix
            assert key not in records
            if key not in cards:
                assert host in body["text"] and f"{agent} → root" in body["text"]
            assert secret not in str(body) and body["actorId"] == approver
            if body["heading"] == "Sudo request":
                offers.append([item["id"] for item in body["choices"]])
                assert ("unrestricted root" in body["text"].lower()) == (len(offers[-1]) > 2)
            seen.append(key)
            records[key] = dict(requestId=key, messageId=message, state="pending",
                                actorId=None, choiceId=None, decidedAt=None, expiresAt=body["expiresAt"])
            self.server.actor = body["actorId"]
        else:
            key = self.path.removeprefix(prefix+"/")
        if self.command == "DELETE" and key not in records:
            self.send_response(404)
            self.end_headers()
            return
        result = records[key]
        if self.command == "DELETE" and key in cards:
            closed_cards.append(key)
        if self.command == "GET" and choice != "timeout":
            result.update(state="resolved", actorId=self.server.actor, choiceId=choice, decidedAt=iso(time.time()))
            if choice == "wrong":
                result.update(actorId=actor, choiceId="approve")
            if choice == "replay":
                result = records[seen[0]]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(result).encode())

    do_GET = do_DELETE = do_POST


server = HTTPServer(("127.0.0.1", 9443), Fixture)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain("/usr/local/share/ca-certificates/agent.crt", "key.pem")
server.socket = tls.wrap_socket(server.socket, server_side=True)
threading.Thread(target=server.serve_forever, daemon=True).start()


target = agent+"@127.0.0.1"
ssh = ["ssh", "-oStrictHostKeyChecking=accept-new", "-oBatchMode=yes", "-oIdentitiesOnly=yes"]
for method in ("password", "keyboard-interactive", "none"):
    attempt = run(ssh + ["-v", "-oPreferredAuthentications="+method, target, "sudo id"],
                  capture_output=True, timeout=6)
    advertised = [line.split(b"continue: ")[1] for line in attempt.stderr.splitlines()
                  if b"Authentications that can continue: " in line]
    assert attempt.returncode == 255 and advertised and set(advertised) == {b"publickey"}, advertised
run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "wrong"], check=True)
assert run(ssh+["-i", "wrong", target, "sudo id"]).returncode == 255
ssh += ["-i", "agent", target]
print("PASS key-only negotiation and wrong-key refusal")


def check(command, approved=False):
    result = run(ssh+[command], capture_output=True, timeout=15)
    print(choice, result.returncode, result.stdout[:60], result.stderr[:120])
    assert (result.returncode == 0) == approved
    assert (b"uid=0(root)" in result.stdout) == approved


choice = "approve"
for invalid in ("id", "sudo -i", "sudo id\nsudo id", "sudo printf --token=hidden"):
    check(invalid)
Path("/tmp/alias").symlink_to("/usr/bin/id")
check("sudo /tmp/alias")
check("sudo id " + "x "*650)
(base/"host").write_text("wrong.invalid")
check("sudo id")
(base/"host").write_text(host)
assert not seen
for choice in ["approve", "deny", "wrong", "replay", "timeout"]:
    check("sudo --reason 'Check identity' id", choice == "approve")
assert len(seen) == 5
policy = base/"max_window_minutes"
assert policy.read_text().strip() == "0"
ledger = Path("/var/log/agent-sudo/operations.jsonl")
assert ledger.stat().st_uid == 0 and ledger.stat().st_mode & 0o777 == 0o600
assert run(["runuser", "-u", "agent-review", "--", "test", "-r", str(ledger)]).returncode == 1

def batch(lines, expected, output=b""):
    result = run(ssh+["maintenance"], input=lines, capture_output=True, timeout=15)
    assert result.returncode == expected and result.stdout == output, result.returncode

choice = "quarter"
batch(b"sudo id\n", 126)
assert offers[-1] == ["approve", "deny"]
choice = "approve"
start = len(offers)
batch(b"sudo whoami\nsudo whoami\n", 0, b"root\nroot\n")
assert len(offers) == start + 2
policy.write_text("invalid")
batch(b"sudo id\n", 126)
assert len(offers) == start + 2
policy.write_text("15")
reporting = base/"eldstad_reports"
assert reporting.read_text().strip() == "off"
choice = "quarter"
batch(b"sudo true\n", 0)
assert not reports
reporting.write_text("program")
choice = "hour"
batch(b"sudo id\n", 126)
assert offers[-1] == ["approve", "deny", "quarter"]
choice = "quarter"
check("sudo id")
assert offers[-1] == ["approve", "deny"]
choice = "approve"
batch(b"sudo false\n", 1)
broken = Path("/usr/bin/fixture-unlaunchable")
broken.write_text("#!/nonexistent-fixture-interpreter\n")
broken.chmod(0o755)
batch(b"sudo fixture-unlaunchable\n", 126)
assert '"event": "launch-error"' in ledger.read_text()
ledger.chmod(0o644)
check("sudo id")
ledger.chmod(0o600)
print("PASS host window limits, one-off isolation, ledger permissions")


def start_window():
    shell = sp.Popen(ssh+["maintenance"], stdin=sp.PIPE, stdout=sp.PIPE)
    shell.stdin.write(b"sudo id\n")
    shell.stdin.flush()
    import select
    assert select.select([shell.stdout], [], [], 10)[0]
    assert b"uid=0" in shell.stdout.readline()
    return shell


assert not reports  # No reports for one-off commands, even with reporting enabled.
choice = "quarter"
blocked = Path("/usr/bin/fixture-block")
blocked.write_text("""#!/bin/sh
for i in $(seq 1 50); do
    if test -f /fixture/started; then echo output-marker; exit 0; fi
    sleep 0.1
done
exit 2
""")
blocked.chmod(0o755)
batch(b"sudo --reason reason-marker fixture-block argument-marker\n", 0, b"output-marker\n")
assert len(reports) == 2 and "Started" in reports[0] and "Exit 0" in reports[1]
batch(b"sudo fixture-unlaunchable\n", 126)
assert len(reports) == 3 and "Launch failed" in reports[-1]
reject_reports = True
batch(b"sudo false\n", 1)
reject_reports = False
assert "Started" in reports[-2] and "Exit 1" in reports[-1]
assert '"event": "report-error"' in (state/"audit.jsonl").read_text()
shell = start_window()
choice = "timeout"  # stop control stays pending
shell.stdin.write(b"sudo printf audit-fixture\n")
shell.stdin.flush()
assert shell.stdout.read(13) == b"audit-fixture"
shell.stdin.write(b"sudo whoami\n")
shell.stdin.flush()
assert shell.stdout.readline() == b"root\n"
choice = "deny"
check("sudo id")
choice = "stop"
out, _ = shell.communicate(b"sudo id\n", timeout=10)
assert shell.returncode != 0 and not out
choice = "quarter"
shell = start_window()
time.sleep(3.2)
out, _ = shell.communicate(b"sudo id\n", timeout=10)
assert shell.returncode != 0 and not out
reporting.write_text("arguments")
choice = "quarter"
shell = start_window()
choice = "timeout"
out, _ = shell.communicate(b"sudo --reason reason-marker printf 'two words &lt;'\n", timeout=10)
assert shell.returncode == 0 and out == b"two words &lt;"
assert '["/usr/bin/printf", "two words &amp;lt;"]' in reports[-2]
assert "two words" not in reports[-1]
reporting.write_text("card-arguments")
unsupported = True
choice = "quarter"
batch(b"sudo whoami\n", 126)
assert not cards and not card_events
unsupported = False
shell = start_window()
choice = "timeout"
out, _ = shell.communicate(b"sudo --reason reason-marker printf 'two words &lt;'\n", timeout=10)
assert shell.returncode == 0 and out == b"two words &lt;"
assert len(cards) == 1 and closed_cards == list(cards)
assert all(key == closed_cards[0] for key, _ in card_events)
assert [(e["stage"], e["text"]) for _, e in card_events] == [
    ("start", "/usr/bin/id"), ("exit", "Exit 0"),
    ("start", "/usr/bin/printf 'two words &lt;'"), ("exit", "Exit 0")]
reporting.write_text("card-program")
choice = "quarter"
shell = start_window()
choice = "stop"
out, _ = shell.communicate(b"sudo whoami\n", timeout=10)
assert shell.returncode == 126 and not out and len(card_events) == 6
assert card_events[-2][1]["text"] == "id"
choice = "quarter"
reject_reports = True
batch(b"sudo false\n", 1)
reject_reports = False
assert card_events[-1][1]["text"] == "Exit 1"
batch(b"sudo fixture-unlaunchable\n", 126)
assert card_events[-1][1]["stage"] == "launch-error"
assert "Launch failed" in card_events[-1][1]["text"]
assert len(card_events) == 9
print("PASS live card binding, updates, close, stop, failure and unsupported server")
reporting.write_text("arguments")
policy.write_text("60")
choice = "hour"
report_done.clear()
shell = start_window()
assert report_done.wait(5)
assert offers[-1] == ["approve", "deny", "quarter", "hour"]
server.shutdown()
server.server_close()
out, _ = shell.communicate(b"sudo id\n", timeout=10)
assert shell.returncode != 0 and not out
check("sudo id")
log = (state/"audit.jsonl").read_text()
assert secret not in log and "Check identity" not in log
assert all(f'"event": "{e}"' in log for e in ["bound","deny","approve","expired","window-use","stop"])
events = [json.loads(row) for row in ledger.read_text().splitlines()]
review = [json.loads(row) for row in log.splitlines()]
assert secret not in ledger.read_text() and "Check identity" not in ledger.read_text()
attempts = {e["invocation"]: e for e in events if e["event"] == "attempt"}
card_attempts = {e["eventId"] for _, e in card_events}
assert len(card_attempts) == 5 and card_attempts <= attempts.keys()
for child, event in card_events:
    attempt = attempts[event["eventId"]]
    assert attempt["grant"] == cards[child]
    assert attempt["message"] == records[child]["messageId"]
assert len(attempts) == 21, [(e["program"],e["event"]) for e in events]
assert all(marker not in text for text in reports for marker in
           ("reason-marker", "argument-marker", "output-marker", "audit-fixture", "uid=0"))
expected_reports = []
for invocation, attempt in attempts.items():
    if invocation not in card_attempts and attempt["source"] != "approve" and attempt["program"] != "true":
        result = next(e for e in events if e["invocation"] == invocation
                      and e["event"] in ("launch-error", "exit"))
        stages = ["Launch failed"] if result["event"] == "launch-error" else [
            "Started", f"Exit {result['code']}"]
        expected_reports.extend((invocation, attempt["session"], attempt["program"], stage)
                                for stage in stages)
    matching = [e for e in review if e["invocation"] == invocation and e["event"] == attempt["source"]]
    assert len(matching) == 1 and matching[0]["sha256"] == attempt["sha256"]
    assert attempt["caller"] == agent
    assert attempt["actor"] == approver and attempt["request"] == matching[0]["request"]
    assert attempt["message"] == matching[0]["message"]
    assert attempt["session"] == matching[0]["session"]
    assert attempt["executable"].startswith("/")
    if attempt["source"] == "window-use":
        assert attempt["argv"] in (["/usr/bin/whoami"], ["/usr/bin/printf", "audit-fixture"],
                                  ["/usr/bin/printf", "two words &lt;"])
        assert any(e["request"] == attempt["grant"] and e["source"] == "quarter"
                   for e in attempts.values())
    else:
        assert "argv" not in attempt
assert len(reports) == len(expected_reports)
for text, expected in zip(reports, expected_reports):
    assert all(field in text for field in expected)
print("PASS live Eldstad reports, correlation, privacy, failure isolation")
for event in review:
    if event["event"] in ("deny","expired","stop","error"):
        assert event["invocation"] not in attempts
assert "audit-fixture" not in log
assert any(e.get("argv") == ["/usr/bin/printf", "audit-fixture"] for e in events)
assert any(e["event"] == "exit" and e["code"] == 1 for e in events)
assert any(e["event"] == "launch-error" for e in events)
assert len({e["invocation"] for e in events if e["event"] in ("exit","launch-error")}) == len(attempts)
print("PASS correlated root audit, refusal, nonzero exit, launch failure")
# Cleanup must fail closed if the managed account identity has drifted.
run(["usermod", "-c", "changed", agent], check=True)
assert run(["sh", str(base/"remove.sh")]).returncode != 0
assert run(["id", agent]).returncode == 0 and not (base/"authorized_keys").exists()
run(["usermod", "-c", "", agent], check=True)
run(["sh", str(base/"remove.sh")], check=True)
assert not home.exists()
assert ledger.exists()
assert not base.exists() and not state.exists() and config.read_bytes() == before
assert not Path("/etc/sudoers.d/agent-sudo").exists()
assert run(["getent", "passwd", agent]).returncode != 0
assert any(p.read_text() == log for p in Path("/var/lib").glob("agent-sudo-audit.*/data/audit.jsonl"))
print("PASS", host)

# Reinstall with a different account and the actual Discord relay. Only the
# Discord REST API and the signed human client are simulated.
import asyncio
import unittest
from aiohttp import web
from test_discord_relay import DiscordRelay, ACTOR

agent = "codex-agent" if agent != "codex-agent" else "build_2"
approver = ACTOR
provider = "discord"
url = secret
assert install("invalid") != 0
assert not base.exists() and not state.exists() and config.read_bytes() == before
assert install(secret) == 0
assert (base/"provider").read_text() == "discord"
assert run(["runuser", "-u", agent, "--", "test", "-r", str(state/"webhook")]).returncode == 1
source.write_text(source.read_text().replace("TTL = 120", "TTL = 5").replace(" < 3:", " < 0:"))
# The lab stubs systemctl. Re-read the Match block for the new user.
os.kill(int(Path("/run/sshd.pid").read_text()), signal.SIGHUP)
ssh[-1] = agent + "@127.0.0.1"
for attempt in range(20):
    time.sleep(.1)
    if run(ssh + ["id"], capture_output=True, timeout=4).returncode == 126:
        break
else:
    raise AssertionError("Expected the new forced command after sshd reload")


class DiscordSSH(DiscordRelay):
    relay_secret = secret

    async def test_real_ssh(self):
        site = web.TCPSite(self.client.server.runner, "127.0.0.1", 9443, ssl_context=tls)
        await site.start()

        async def message(count):
            async with asyncio.timeout(8):
                while len(self.messages) < count:
                    await asyncio.sleep(.02)
                self.message = self.messages[next(reversed(self.messages))]
                # The fake Discord server records the POST before the relay
                # has bound its response. Click only after the host has the ID.
                expected = str(UUID(int=int(self.message["id"])))
                while True:
                    rows = (state/"audit.jsonl").read_text().splitlines(keepends=True)
                    if any(row.endswith("\n") and json.loads(row)["message"] == expected
                           for row in rows):
                        break
                    await asyncio.sleep(.02)
            self.assertIn(agent + " → root", self.message["content"])
            self.assertNotIn(secret, self.message["content"])

        for count, button in enumerate((0, 1, None), 1):
            task = asyncio.create_task(asyncio.to_thread(
                run, ssh+["sudo id"], capture_output=True, timeout=12))
            try:
                await message(count)
            except TimeoutError:
                result = await task
                print("Missing prompt", count, result.returncode, result.stderr[:120])
                raise
            if button is not None:
                self.assertEqual((await self.interact(self.click(button))).status, 200)
            result = await task
            self.assertEqual(result.returncode, 0 if button == 0 else 126)
            self.assertEqual(b"uid=0(root)" in result.stdout, button == 0)

        (base/"max_window_minutes").write_text("15")
        proc = await asyncio.create_subprocess_exec(*ssh, "maintenance", stdin=sp.PIPE, stdout=sp.PIPE)
        proc.stdin.write(b"sudo whoami\nsudo whoami\n")
        await message(4)
        self.assertEqual((await self.interact(self.click(2))).status, 200)
        await message(5)
        for _ in range(2):
            self.assertEqual(await asyncio.wait_for(proc.stdout.readline(), 6), b"root\n")
        self.assertEqual((await self.interact(self.click(0))).status, 200)
        output, _ = await asyncio.wait_for(proc.communicate(b"sudo id\n"), 6)
        self.assertEqual((proc.returncode, output), (126, b""))
        audit = (state/"audit.jsonl").read_text()
        self.assertNotIn(secret, audit)
        self.assertIn(ACTOR, audit)
        for event in ("approve", "deny", "expired", "quarter", "window-use", "stop"):
            self.assertIn(f'"event": "{event}"', audit)


suite = unittest.TestSuite([DiscordSSH("test_real_ssh")])
if not unittest.TextTestRunner().run(suite).wasSuccessful():
    raise SystemExit(1)
run(["sh", str(base/"remove.sh")], check=True)
assert not base.exists() and not state.exists() and config.read_bytes() == before
assert run(["getent", "passwd", agent]).returncode != 0
print("PASS Discord SSH approval, denial, timeout, window, revocation and rollback", agent)
