"""Install over a trusted human SSH connection using a dedicated public key."""
import argparse
import base64
import json
from pathlib import Path
import re
import shlex
import subprocess as sp
import sys
import zlib

from settings import validate, window_limit, report_mode

HERE = Path(__file__).resolve().parent


def bundle(pub, host, admin, endpoint, actor, max_window_minutes=0, *,
           agent_user="agent", provider="eldstad", eldstad_reports="off"):
    settings = validate(host, admin, endpoint, actor, agent_user=agent_user, provider=provider)
    settings["max_window_minutes"] = window_limit(max_window_minutes)
    settings["eldstad_reports"] = report_mode(provider, eldstad_reports)
    fields = pub.split()
    if len(fields) < 2 or fields[0] != "ssh-ed25519" or not re.fullmatch("[a-zA-Z0-9+/=]+", fields[1]):
        raise ValueError("Expected an Ed25519 public key")
    files = {name: (HERE/name).read_text() for name in
             ("dispatch.py", "force", "install.sh", "remove.sh", "settings.py", "privacy.py")}
    files.update({"decisions.py": (HERE.parent/"decisions.py").read_text(),
                  "agent.pub": " ".join(fields[:2])+"\n", **settings})
    data = base64.b64encode(zlib.compress(json.dumps(files).encode())).decode()
    return f"""import base64,json,tempfile,subprocess,sys,zlib
from pathlib import Path
with tempfile.TemporaryDirectory(dir='/root') as work:
    for name, content in json.loads(zlib.decompress(base64.b64decode('{data}'))).items():
        (Path(work)/name).write_text(content)
    subprocess.run(['/bin/sh','install.sh',sys.argv[1]],cwd=work,check=True)
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", help="Exact output of hostname on the server")
    parser.add_argument("--admin", required=True, help="Existing human sudo account")
    parser.add_argument("--agent-user", default="agent", help="New, dedicated SSH account (default: agent)")
    parser.add_argument("--address", help="SSH host or alias, defaults to host")
    service = parser.add_mutually_exclusive_group(required=True)
    service.add_argument("--eldstad", help="Eldstad HTTPS hostname, optionally with port")
    service.add_argument("--discord-relay", help="Discord relay HTTPS hostname, optionally with port")
    parser.add_argument("--actor", required=True, help="Approver's Eldstad UUID or Discord user ID")
    parser.add_argument("--public-key", type=Path, required=True, help="Dedicated Ed25519 .pub file")
    parser.add_argument("--max-window-minutes", choices=(0, 15, 60), type=int, default=0,
                        help="Largest unrestricted root window (default 0). Enabling windows stores subsequent argv in a root-only file.")
    parser.add_argument("--eldstad-reports", choices=("off", "program", "arguments", "card-program", "card-arguments"), default="off",
                        help="Post live timed-window events to Eldstad. Redact webhook paths in access logs.")
    parser.add_argument("--confirm-isolation", action="store_true", required=True,
                        help="I verified the worker cannot use admin credentials, privileged "
                             "services or the approver's chat sessions and tools, and "
                             "connects over the same SSH route used for setup")
    args = parser.parse_args()
    address = args.address or args.host
    if not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9.-]*", address):
        parser.error("Use a DNS name, IPv4 address or SSH alias")
    if not sys.stdin.isatty():
        parser.error("Run from an interactive terminal")
    if args.public_key.suffix != ".pub":
        parser.error("Supply only a .pub file")
    try:
        payload = bundle(args.public_key.read_text(), args.host, args.admin,
                         args.eldstad if args.eldstad is not None else args.discord_relay,
                         args.actor, args.max_window_minutes, agent_user=args.agent_user,
                         eldstad_reports=args.eldstad_reports, provider="discord" if args.discord_relay is not None else "eldstad")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    if args.eldstad_reports != "off":
        warning = ("Requires live cards. Timed grants fail closed on older servers."
                   if args.eldstad_reports.startswith("card-") else
                   "Protect the webhook secret in URL paths and notification previews.")
        print(f"Eldstad will receive window reports ({args.eldstad_reports}). {warning}", file=sys.stderr)
    if args.max_window_minutes:
        print("Timed grants allow unrestricted root. Subsequent arguments are retained "
              "in the root-only operations log. Never include secrets.", file=sys.stderr)
    command = "sudo /usr/bin/python3 -I -c " + shlex.quote(payload) + ' "$SSH_CONNECTION"'
    return sp.call(["ssh", "-t", "-oStrictHostKeyChecking=yes", "-oControlPath=none",
                    args.admin+"@"+address, command])


if __name__ == "__main__":
    sys.exit(main())
