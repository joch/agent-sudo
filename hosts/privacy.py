"""Conservative screening before approval. Never assume unflagged data is safe."""
from pathlib import Path
import re


_SENSITIVE = re.compile(
    r"password|passwd|secret|token|credential|authorization|bearer|"
    r"api[-_ ]?key|private[-_ ]?key|://|[A-Za-z0-9_+=/-]{48,}|"
    r"passphrase|sshpass|/api/hooks/incoming/|"
    r"(?:access|client|signing|encryption)[-_ ]?key|"
    r"--(?:pass|auth|cookie|proxy-user|userpwd|key|header)(?:[=\s]|$)|"
    r"(?:^|[^a-z0-9])(?:pass|pwd|auth|cookie|session(?:[-_]?id)?|"
    r"database_url|redis_url|dsn|webhook|pin|otp)\s*[:=]|"
    r"\bbasic\s+[a-z0-9+/]{6,}={0,2}|"
    r"[^\s/:@]{1,128}:[^\s/@]{1,128}@|"
    r"(?:gh[pousr]_|github_pat_|sk-|xox[baprs]-|glpat-)[a-z0-9_-]{16,}|"
    r"(?:AKIA|ASIA)[A-Z0-9]{16}|eyJ[\w-]{4,}\.[\w-]+\.[\w-]+",
    re.ASCII | re.IGNORECASE,
)

# Short options are program-specific. For example, journalctl -u names a unit.
_OPTIONS = {
    "curl": ("-u", "-U", "-b", "-H", "--user", "--proxy-header"),
    "mysql": ("-p",),
    "mariadb": ("-p",),
    "redis-cli": ("-a",),
    "docker": ("login",),
    "podman": ("login",),
}
_ERROR = "Sensitive or unsafe command text"


def reject_sensitive(*values: str) -> None:
    """Check raw input and, separately, parsed fields. Do not echo them on error."""
    if any(not v.isascii() or not v.isprintable() for v in values):
        raise ValueError(_ERROR)
    if _SENSITIVE.search(" ".join(values)):
        raise ValueError(_ERROR)
    for index, value in enumerate(values):
        options = _OPTIONS.get(value.rsplit("/", 1)[-1])
        if options and any(arg.startswith(options) for arg in values[index + 1:]):
            raise ValueError(_ERROR)


def safe_label(path: str | Path) -> str:
    """Keep only a short executable basename suitable for the protected ledger."""
    name = Path(path).name
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._+-]{0,47}", name):
        return "[redacted]"
    try:
        reject_sensitive(name)
    except ValueError:
        return "[redacted]"
    return name
