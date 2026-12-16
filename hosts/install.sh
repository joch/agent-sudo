#!/bin/sh
# Called from the bootstrap's private, root-owned staging directory.
set -eu
umask 077
export LC_ALL=C
base=/usr/local/lib/agent-sudo
state=/var/lib/agent-sudo
home=/var/lib/agent-sudo-user
rule=/etc/sudoers.d/agent-sudo
config=/etc/ssh/sshd_config
target=$(cat host)
admin=$(cat admin)
agent=$(cat agent_user)
context=$(/usr/bin/python3 -I - "$1" <<'PYSET'
import sys
from pathlib import Path
sys.path.insert(0, str(Path.cwd()))
from settings import validate, connection_context, window_limit, report_mode
validate(*(Path(k).read_text() for k in ("host", "admin", "endpoint", "actor")),
         agent_user=Path("agent_user").read_text(), provider=Path("provider").read_text())
report_mode(Path("provider").read_text(), Path("eldstad_reports").read_text())
minutes = Path("max_window_minutes").read_text()
if window_limit(int(minutes)) != minutes:
    sys.exit("Invalid window limit")
print(connection_context(sys.argv[1]))
PYSET
)
id "$admin" >/dev/null
[ "$(id -u)" = 0 ] && [ "$(hostname)" = "$target" ] || exit 1
[ -f "$config" ] && [ ! -L "$config" ] || exit 1
for path in "$base" "$state" "$home" "$rule"; do
    if [ -e "$path" ] || [ -L "$path" ]; then echo "Already present: $path"; exit 1; fi
done
for name in "$agent" agent-review; do
    for db in passwd group; do
        # getent returns 2 for a missing key. Abort on lookup errors.
        if getent "$db" "$name" >/dev/null; then
            echo "Account or group already present: $name" >&2
            exit 1
        else
            [ "$?" = 2 ] || exit 1
        fi
    done
done
command -v pgrep >/dev/null
command -v systemctl >/dev/null
ssh-keygen -lf agent.pub >/dev/null
key=$(awk 'NR==1 && $1=="ssh-ed25519" && $2 ~ /^[A-Za-z0-9+\/=]+$/ {print $2}' agent.pub)
[ -n "$key" ]
/usr/sbin/sshd -t
visudo -c >/dev/null
printf '%s %s = (root:root) NOPASSWD: NOSETENV: %s/dispatch.py ""\n' "$agent" "$target" "$base" > policy
visudo -cf policy

# Keep the Match section at EOF so global directives after a distro Include
# cannot be captured. Preserve the prior file and reject concurrent changes.
cat > match <<END

# BEGIN managed agent-sudo
Match User $agent
    AuthenticationMethods publickey
    PubkeyAuthentication yes
    PubkeyAcceptedAlgorithms ssh-ed25519
    AuthorizedKeysFile /usr/local/lib/agent-sudo/authorized_keys
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    DisableForwarding yes
    PermitTTY no
    PermitUserRC no
    ForceCommand /usr/local/lib/agent-sudo/force
Match User agent-review
    DenyUsers agent-review
# END managed agent-sudo
END
if grep -Fq '# BEGIN managed agent-sudo' "$config"; then exit 1; fi
install -d -m 755 "$base"
install -m 700 remove.sh "$base/"
install -m 644 agent_user "$base/"
trap 'sh "$base/remove.sh"' EXIT
trap 'exit 1' INT TERM HUP
install -m 644 decisions.py settings.py privacy.py host endpoint actor provider max_window_minutes eldstad_reports "$base/"
install -m 755 force dispatch.py "$base/"
install -m 600 match "$base/"
useradd -r -U -M -d "$state" -s /usr/sbin/nologin agent-review
getent passwd agent-review > "$base/reviewer.passwd"
useradd -r -U -M -d "$home" -s /bin/sh "$agent"
getent passwd "$agent" > "$base/agent.passwd"
for name in "$agent" agent-review; do
    [ "$(id -Gn "$name")" = "$name" ]
    [ "$(passwd -S "$name" | cut -d " " -f 2)" = L ]
done
install -d -m 700 -o agent-review -g agent-review "$state"
install -d -m 755 "$home"
/usr/bin/python3 -I - <<'PY'
import getpass, os, pwd, re, sys, warnings
from pathlib import Path
warnings.simplefilter("error", getpass.GetPassWarning)
endpoint = re.escape(Path("endpoint").read_text())
if Path("provider").read_text() == "discord":
    value = getpass.getpass("Paste dedicated Discord relay secret (hidden): ").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
        sys.exit("Unexpected relay secret format")
else:
    value = getpass.getpass("Paste dedicated Eldstad webhook URL (hidden): ").strip()
    if not re.fullmatch(r"https://" + endpoint + r"/api/hooks/incoming/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/[A-Za-z0-9_-]{43}",value):
        sys.exit("Unexpected webhook origin or format")
with open("/var/lib/agent-sudo/webhook","x") as f:
    f.write(value)
    os.fchown(f.fileno(), pwd.getpwnam("agent-review").pw_uid, -1)
PY

install -m 600 "$config" "$base/before"
cp -p "$config" "$base/candidate"
cat match >> "$base/candidate"
/usr/sbin/sshd -t -f "$base/candidate"
# Check both the actual route and the local recovery context. The former
# uses a numeric client hostname and therefore requires UseDNS no.
for route in "$context" host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22; do
    /usr/sbin/sshd -T -C "user=$admin,$route" > before-human
    /usr/sbin/sshd -T -f "$base/candidate" -C "user=$admin,$route" > after-human
    cmp before-human after-human
    /usr/sbin/sshd -T -f "$base/candidate" -C "user=$agent,$route" > effective
    while IFS= read -r setting; do
        grep -Fqx "$setting" effective || { echo "Missing SSH restriction: $setting"; exit 1; }
    done <<'END'
usedns no
authenticationmethods publickey
pubkeyauthentication yes
pubkeyacceptedalgorithms ssh-ed25519
authorizedkeysfile /usr/local/lib/agent-sudo/authorized_keys
authorizedkeyscommand none
passwordauthentication no
kbdinteractiveauthentication no
disableforwarding yes
permittty no
permituserrc no
forcecommand /usr/local/lib/agent-sudo/force
END
done
# Retain a protected ledger across removal and reinstallation.
ledger=/var/log/agent-sudo
if [ ! -e "$ledger" ] && [ ! -L "$ledger" ]; then
    mkdir -m 700 "$ledger"
fi
[ -d "$ledger" ] && [ ! -L "$ledger" ] && [ "$(stat -c '%u:%g:%a' "$ledger")" = 0:0:700 ] || exit 1
log="$ledger/operations.jsonl"
if [ -e "$log" ] || [ -L "$log" ]; then
    [ -f "$log" ] && [ ! -L "$log" ] && [ "$(stat -c '%u:%g:%a:%h' "$log")" = 0:0:600:1 ] || exit 1
fi
install -m 440 policy "$rule"
visudo -c >/dev/null
sudo -l -U "$agent" "$base/dispatch.py" >/dev/null
if sudo -l -U "$agent" /usr/bin/id >/dev/null 2>&1 ||
   sudo -l -U "$agent" "$base/dispatch.py" extra >/dev/null 2>&1; then exit 1; fi
tmp=$(mktemp /etc/ssh/.agent-sudo.XXXXXXXX)
cp -p "$base/candidate" "$tmp"
cmp "$config" "$base/before"
mv -f "$tmp" "$config"
systemctl reload ssh
# The key is activated only after all checks and the SSH reload.
printf 'restrict,command="%s/force" ssh-ed25519 %s\n' "$base" "$key" > "$base/authorized_keys"
chmod 644 "$base/authorized_keys"
trap - EXIT INT TERM HUP
echo "Key-only $agent installed on $target"
