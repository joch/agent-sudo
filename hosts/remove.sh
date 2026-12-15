#!/bin/sh
# Also called automatically when setup fails before key activation.
set -eu
umask 077
base=/usr/local/lib/phone-sudo
state=/var/lib/phone-sudo
home=/var/lib/codex-agent
rule=/etc/sudoers.d/phone-sudo
config=/etc/ssh/sshd_config
[ "$(id -u)" = 0 ] && [ -f "$base/remove.sh" ] || exit 1
rm -f "$base/authorized_keys" "$rule"
visudo -c >/dev/null
for name in codex-agent phone-review; do
    if getent passwd "$name" >/dev/null && pgrep -u "$name" >/dev/null; then
        sleep 2
        if pgrep -u "$name" >/dev/null; then
            echo "Key and grant disabled. Wait for active processes, then retry." >&2
            exit 1
        fi
    fi
done
if grep -Fq '# BEGIN managed phone-sudo' "$config"; then
    if ! cmp -s "$config" "$base/candidate"; then
        echo "SSH config changed. Preserve edits and remove the phone-sudo block manually before retrying." >&2
        exit 1
    fi
    tmp=$(mktemp /etc/ssh/.phone-sudo.XXXXXXXX)
    cp -p "$config" "$tmp"
    cat "$base/before" > "$tmp"
    /usr/sbin/sshd -t -f "$tmp"
    cmp "$config" "$base/candidate"
    mv -f "$tmp" "$config"
    systemctl reload ssh
fi
if [ -d "$state" ]; then
    chown root:root "$state"
    chmod 700 "$state"
    rm -f "$state/webhook" "$state/pending.lock"
    if ! rmdir "$state" 2>/dev/null; then
        archive=$(mktemp -d /var/lib/phone-sudo-audit.XXXXXXXX)
        mv "$state" "$archive/data"
        echo "Audit retained in $archive/data"
    fi
fi
for name in codex-agent phone-review; do
    if getent passwd "$name" >/dev/null; then userdel "$name"; fi
done
if [ -d "$home" ]; then rmdir "$home"; fi
rm -f "$base/dispatch.py" "$base/decisions.py" "$base/host" "$base/endpoint" "$base/actor" "$base/force" "$base/remove.sh" \
      "$base/before" "$base/candidate" "$base/match"
rmdir "$base"
echo 'Local phone sudo removed. Retire only unused webhooks.'
