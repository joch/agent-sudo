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

from settings import validate

HERE = Path(__file__).resolve().parent


def bundle(pub, host, admin, endpoint, actor):
    settings = validate(host, admin, endpoint, actor)
    fields = pub.split()
    if len(fields) < 2 or fields[0] != "ssh-ed25519" or not re.fullmatch("[a-zA-Z0-9+/=]+", fields[1]):
        raise ValueError("Expected an Ed25519 public key")
    files = {name: (HERE/name).read_text() for name in
             ("dispatch.py", "force", "install.sh", "remove.sh", "settings.py")}
    files.update({"decisions.py": (HERE.parent/"decisions.py").read_text(),
                  "agent.pub": " ".join(fields[:2])+"\n", **settings})
    data = base64.b64encode(zlib.compress(json.dumps(files).encode())).decode()
    return f"""import base64,json,tempfile,subprocess,zlib
from pathlib import Path
with tempfile.TemporaryDirectory(dir='/root') as work:
    for name, content in json.loads(zlib.decompress(base64.b64decode('{data}'))).items():
        (Path(work)/name).write_text(content)
    subprocess.run(['/bin/sh','install.sh'],cwd=work,check=True)
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", help="Exact output of hostname on the server")
    parser.add_argument("--admin", required=True, help="Existing human sudo account")
    parser.add_argument("--address", help="SSH host or alias, defaults to host")
    parser.add_argument("--eldstad", required=True, help="HTTPS hostname, optionally with port")
    parser.add_argument("--actor", required=True, help="Approver's immutable Eldstad user UUID")
    parser.add_argument("--public-key", type=Path, required=True, help="Dedicated Ed25519 .pub file")
    args = parser.parse_args()
    address = args.address or args.host
    if not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9.-]*", address):
        parser.error("Use a DNS name, IPv4 address or SSH alias")
    if not sys.stdin.isatty():
        parser.error("Run from an interactive terminal")
    if args.public_key.suffix != ".pub":
        parser.error("Supply only a .pub file")
    try:
        payload = bundle(args.public_key.read_text(), args.host, args.admin, args.eldstad, args.actor)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    command = "sudo /usr/bin/python3 -I -c " + shlex.quote(payload)
    return sp.call(["ssh", "-t", "-oStrictHostKeyChecking=yes", "-oControlPath=none",
                    args.admin+"@"+address, command])


if __name__ == "__main__":
    sys.exit(main())
