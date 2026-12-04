"""The per-install API token (pilot hardening item 8). Standard library only.

The API used to run with no authentication unless somebody set
AGENTMETRY_API_KEY, and `doctor` reported that as "[OK] loopback only (no API
key needed)". Loopback is not a boundary: every process on the machine, and any
web page that gets a request through, could read the whole trail, export the
evidence pack, inject events and close detections.

Now the first boot writes a random token to `<data dir>/api-token`, and every
route requires it. The hook, the CLI and the OTel receiver read the same file,
so nothing has to be configured. AGENTMETRY_API_KEY still wins when it is set
(a fleet that distributes its own key), and AGENTMETRY_AUTH_DISABLED=1 is the
explicit development override.

The file is created owner-only: mode 0600 on POSIX, and on Windows the
inherited ACL is replaced with one entry for the current user. A machine-wide
service install (the MSI) sets AGENTMETRY_TOKEN_SHARED=1 so that developers'
hooks, which run as each user, can read a token the service created; the MSI is
then responsible for that file's ACL.

Standard library only: the hook reads this on every tool call.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from agentmetry.core.paths import data_dir

TOKEN_FILE = "api-token"  # noqa: S105 (a file name, not a secret)
INGEST_TOKEN_FILE = "ingest-token"  # noqa: S105 (a file name, not a secret)
#: BUILTIN\Users, by SID so it resolves on any display language.
_USERS_SID = "*S-1-5-32-545"
_TRUTHY = ("1", "true", "yes", "on")


def token_path() -> Path:
    explicit = os.environ.get("AGENTMETRY_API_TOKEN_FILE", "").strip()
    return Path(explicit) if explicit else data_dir() / TOKEN_FILE


def ingest_token_path() -> Path:
    """An ingest-only credential for hooks, when an extension provisions one.

    The core does not mint it. Agentmetry Enterprise writes a host-bound,
    ingest-scoped token here on a machine-wide install, so a developer's hook
    can send events without being able to read the trail or close detections.
    """
    explicit = os.environ.get("AGENTMETRY_INGEST_TOKEN_FILE", "").strip()
    return Path(explicit) if explicit else data_dir() / INGEST_TOKEN_FILE


def read_token(path: Path | None = None) -> str:
    """The token on disk, or empty. Never creates one."""
    try:
        return (path or token_path()).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _restrict(path: Path) -> None:
    """Owner-only, best effort. A failure here is reported by `doctor`."""
    import subprocess  # ACL work only; the hook reads tokens on every call
    if os.environ.get("AGENTMETRY_TOKEN_SHARED", "").strip().lower() in _TRUTHY:
        return
    if os.name != "nt":
        os.chmod(path, 0o600)
        return
    user = os.environ.get("USERNAME", "").strip()
    if not user:
        return
    domain = os.environ.get("USERDOMAIN", "").strip()
    principal = f"{domain}\\{user}" if domain else user
    subprocess.run(
        ["icacls", str(path), "/inheritance:r", "/grant:r", f"{principal}:F"],
        capture_output=True, check=False, timeout=15,
    )


_BROAD_PRINCIPALS = ("everyone", "builtin\\users", "authenticated users")


def is_private(path: Path) -> bool | None:
    """Owner-only? None when it cannot be told (or the install shares it on purpose)."""
    import subprocess  # ACL work only; the hook reads tokens on every call
    if os.environ.get("AGENTMETRY_TOKEN_SHARED", "").strip().lower() in _TRUTHY:
        return None
    try:
        if os.name != "nt":
            return (path.stat().st_mode & 0o077) == 0
        out = subprocess.run(
            ["icacls", str(path)], capture_output=True, text=True, check=False, timeout=15
        ).stdout.lower()
    except (OSError, subprocess.SubprocessError):
        return None
    if not out:
        return None
    return not any(p in out for p in _BROAD_PRINCIPALS)


def ensure_token(path: Path | None = None) -> str:
    """The token, creating it once if it does not exist yet."""
    import subprocess  # ACL work only; the hook reads tokens on every call
    target = path or token_path()
    existing = read_token(target)
    if existing:
        return existing
    target.parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_urlsafe(32)
    try:
        # O_EXCL: two processes booting at once must not each write their own.
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return read_token(target)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(token)
    try:
        _restrict(target)
    except (OSError, subprocess.SubprocessError):
        pass
    return token


def write_ingest_token(token: str, path: Path | None = None) -> Path:
    """Write the ingest-only token where hooks look for it.

    On a shared (machine-wide) install every local user's hook must read it,
    so it is granted read to the local Users group; it can only send events.
    Otherwise it is owner-only like the full token. Replaced atomically, so a
    hook never reads half a token.
    """
    import logging
    import subprocess  # ACL work only; the hook reads tokens on every call
    target = path or ingest_token_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(token, encoding="utf-8")
    # Never leave the token world-readable, even for the seconds between the
    # write and the rename: the temp file is created with the final mode.
    try:
        if os.name != "nt":
            os.chmod(tmp, 0o600)
    except OSError:
        logger = logging.getLogger(__name__)
        logger.warning("Could not set 0600 on the ingest-token temp file %s", tmp)
    os.replace(tmp, target)
    try:
        if os.environ.get("AGENTMETRY_TOKEN_SHARED", "").strip().lower() not in _TRUTHY:
            _restrict(target)
        elif os.name == "nt":
            subprocess.run(
                ["icacls", str(target), "/grant", f"{_USERS_SID}:R"],
                capture_output=True, check=False, timeout=15,
            )
        else:
            # The shared case is the Windows MSI. A POSIX machine-wide install
            # has no packaging here yet, so the token stays owner-only and a
            # hook running as another user falls back to AGENTMETRY_API_KEY.
            os.chmod(target, 0o600)
    except (OSError, subprocess.SubprocessError):
        # A token file that stayed group/world-readable must be visible to the
        # operator, not silently swallowed: `doctor` also checks is_private().
        logging.getLogger(__name__).warning(
            "Could not restrict permissions on the ingest token %s; "
            "run `agentmetry doctor` to check", target,
        )
    return target


def signing_key() -> bytes:
    """The shared secret used to authenticate hook-spool rows, or empty.

    Same precedence on both sides (hook and recorder): the configured
    AGENTMETRY_API_KEY, then the ingest-only token, then the full token.
    Empty means auth is disabled (development only); the spool drain then
    accepts unsigned rows, matching the unauthenticated HTTP ingest.
    """
    configured = os.environ.get("AGENTMETRY_API_KEY", "").strip()
    if configured:
        return configured.encode("utf-8")
    ingest = read_token(ingest_token_path())
    if ingest:
        return ingest.encode("utf-8")
    full = read_token()
    return full.encode("utf-8") if full else b""


def ensure_ingest_token(path: Path | None = None) -> str:
    """The ingest-only token, creating it once if it does not exist yet.

    The core used to leave this to Agentmetry Enterprise, which left the open
    source install with one credential that could do everything. A hook that
    runs as another account (Codex's Windows sandbox runs hooks as its own local
    user) then had two choices: be handed the full key, which also reads the
    trail and closes detections, or record nothing. It recorded nothing, and
    nothing said so (#302). An existing token, Enterprise's included, is kept.
    """
    target = path or ingest_token_path()
    existing = read_token(target)
    if existing:
        return existing
    return read_token(write_ingest_token(secrets.token_urlsafe(32), target))


#: The local accounts Codex's Windows sandbox runs commands and hooks as.
CODEX_SANDBOX_ACCOUNTS = ("CodexSandboxOffline", "CodexSandboxOnline")


def codex_sandbox_accounts() -> list[str]:
    """Which of Codex's sandbox accounts exist on this Windows machine."""
    if os.name != "nt":
        return []
    import subprocess  # account lookup only; the hook never calls this
    found = []
    for name in CODEX_SANDBOX_ACCOUNTS:
        try:
            probe = subprocess.run(["net", "user", name], capture_output=True, check=False, timeout=15)
        except (OSError, subprocess.SubprocessError):
            continue
        if probe.returncode == 0:
            found.append(name)
    return found


def grant_read(path: Path, accounts: list[str]) -> list[str]:
    """Add a read entry for each account to the file's ACL. Windows only.

    Only ever called on the ingest-only token: what an account gains is the
    ability to send events, never to read the trail or close a detection.
    """
    if os.name != "nt" or not accounts:
        return []
    import subprocess  # ACL work only; the hook reads tokens on every call
    granted = []
    for name in accounts:
        try:
            done = subprocess.run(
                ["icacls", str(path), "/grant", f"{name}:R"],
                capture_output=True, check=False, timeout=15,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if done.returncode == 0:
            granted.append(name)
    return granted


def readable_by(path: Path, accounts: list[str]) -> list[str] | None:
    """Which of these accounts hold an entry on the file's ACL, or None if it cannot be told."""
    if os.name != "nt":
        return None
    import subprocess  # ACL work only; the hook reads tokens on every call
    try:
        out = subprocess.run(
            ["icacls", str(path)], capture_output=True, text=True, check=False, timeout=15
        ).stdout.lower()
    except (OSError, subprocess.SubprocessError):
        return None
    if not out:
        return None
    return [name for name in accounts if f"\\{name.lower()}:" in out or f" {name.lower()}:" in out]


def auth_disabled() -> bool:
    return os.environ.get("AGENTMETRY_AUTH_DISABLED", "").strip().lower() in _TRUTHY


def client_token() -> str:
    """What a local client (hook, CLI) presents: the configured key, else the file."""
    return os.environ.get("AGENTMETRY_API_KEY", "").strip() or read_token()
