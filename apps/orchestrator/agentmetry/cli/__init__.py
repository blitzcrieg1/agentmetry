"""agentmetry — local ops CLI for the Agentmetry appliance.

Commands: start, stop, status, logs, backup, restore, export, verify, install, uninstall.
Pure stdlib + httpx; never imports the FastAPI app (fast startup, no side effects).
"""

from __future__ import annotations

import argparse
import logging
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import httpx

from agentmetry.core.paths import data_dir

_ORCH_ROOT = Path(__file__).resolve().parents[2]          # apps/orchestrator
_REPO_ROOT = _ORCH_ROOT.parents[1]                        # repo root
_DATA_DIR = data_dir()
_PID_FILE = _DATA_DIR / "agentmetry.pid"
_TASK_NAME = "Agentmetry Orchestrator"

# Paths bundled by backup, relative to the repo root.
_BACKUP_PREFIXES = ("vault/", "apps/orchestrator/data/")
_BACKUP_EXCLUDE_DIRS = {"logs"}
logger = logging.getLogger(__name__)

_BACKUP_EXCLUDE_SUFFIXES = {".pid"}
_CLOSING_DISPOSITIONS = ("resolved", "false_positive", "risk_accepted")


def _base_url(port: int, host: str = "127.0.0.1") -> str:
    display = host if host != "0.0.0.0" else "127.0.0.1"  # noqa: S104
    return f"http://{display}:{port}"


def _api_base_url(port: int) -> str:
    return os.environ.get("AGENTMETRY_URL", "").strip().rstrip("/") or _base_url(port)


def _add_dir_flags(parser: argparse.ArgumentParser) -> None:
    """The path split. Omit the flags and nothing moves.

    `SUPPRESS`, so the same flag on `agentmetry` and on the subcommand do not
    overwrite each other with a default of None.
    """
    parser.add_argument(
        "--data-dir", default=argparse.SUPPRESS,
        help="trail, spool, token and logs (env AGENTMETRY_DATA_DIR)",
    )
    parser.add_argument(
        "--user-profile-dir", default=argparse.SUPPRESS,
        help="the developer home whose IDE configs to install into and check "
        "(env AGENTMETRY_USER_PROFILE_DIR); for a recorder run as root or LocalSystem",
    )
    parser.add_argument(
        "--policy-dir", default=argparse.SUPPRESS,
        help="an extra managed policy location, checked like the platform one "
        "(env AGENTMETRY_POLICY_DIR)",
    )


def _apply_dir_flags(args: argparse.Namespace) -> None:
    """Export the path flags before a command reads data_dir() or the profile.

    Exported, not passed: `start` spawns `serve`, and the hook commands it
    writes run in other processes, all of which read the environment.
    """
    global _DATA_DIR, _PID_FILE
    if getattr(args, "user_profile_dir", None):
        os.environ["AGENTMETRY_USER_PROFILE_DIR"] = args.user_profile_dir
    if getattr(args, "policy_dir", None):
        os.environ["AGENTMETRY_POLICY_DIR"] = args.policy_dir
    if getattr(args, "data_dir", None):
        os.environ["AGENTMETRY_DATA_DIR"] = args.data_dir
        # Only when the flag was given: a caller that already pointed these at
        # a temp tree must not have them recomputed under it.
        _DATA_DIR = data_dir()
        _PID_FILE = _DATA_DIR / "agentmetry.pid"


def _apply_managed_policy(args: argparse.Namespace) -> None:
    """Locks over flags and environment, for this process and everything it starts.

    After `_apply_dir_flags`, so `--data-dir` cannot move a trail a fleet
    locked. Says so when it overrides a flag: a silently ignored flag reads as
    a bug.
    """
    global _DATA_DIR, _PID_FILE
    from agentmetry.core import managed_policy

    try:
        policy = managed_policy.apply_locks()
    except Exception as exc:
        print(f"Managed policy was not applied: {exc}", file=sys.stderr)
        return
    if "data_dir" not in policy.locked:
        return
    if getattr(args, "data_dir", None):
        print("--data-dir ignored: managed policy locks data_dir.", file=sys.stderr)
    _DATA_DIR = data_dir()
    _PID_FILE = _DATA_DIR / "agentmetry.pid"


def _api_headers() -> dict[str, str]:
    from agentmetry.core.api_token import client_token

    key = client_token()
    return {"X-API-Key": key} if key else {}


def _on_dev_server_host(url: str) -> str:
    """Rewrite a loopback sign-in link to `localhost` for the Next dev server.

    The sign-in cookie is host-only, so it is set for whatever host the link is
    opened on. The dev dashboard lives on `localhost:3000` and calls the API as
    `localhost:8000`, and a browser treats `127.0.0.1` and `localhost` as
    different sites. A link on `127.0.0.1` set the cookie for the wrong one, the
    redirect landed on `localhost:3000`, and every API call came back 401 (#301).
    Only the IPv4 loopback literal is rewritten; any other host is left alone.
    """
    parts = urlsplit(url)
    if parts.hostname != "127.0.0.1":
        return url
    netloc = "localhost" + (f":{parts.port}" if parts.port else "")
    return urlunsplit(parts._replace(netloc=netloc))


def cmd_dashboard(args: argparse.Namespace) -> int:
    """Sign the browser in to the local dashboard without giving it the key."""
    from agentmetry.core.operator_identity import os_operator

    base = _api_base_url(args.port)
    try:
        resp = httpx.post(
            f"{base}/api/v1/auth/dashboard-link",
            json={"operator": os.environ.get("AGENTMETRY_OPERATOR_ID", "").strip() or os_operator()},
            headers=_api_headers(), timeout=10.0,
        )
    except Exception:
        print(f"Not running at {base}; start Agentmetry first.")
        return 1
    if resp.status_code != 200:
        print(f"Could not get a sign-in link (HTTP {resp.status_code}): {resp.text}")
        return 1
    url = base + resp.json()["url"]
    if args.dev_server:
        url = _on_dev_server_host(url) + "&next=dev"
    print(url)
    if not args.no_browser:
        import webbrowser

        webbrowser.open(url)
    return 0


def _lan_ip() -> str | None:
    """Best-effort local IPv4 for phone/LAN access hints."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        return ip
    except OSError:
        return None


def _print_lan_hint(port: int) -> None:
    ip = _lan_ip()
    if not ip:
        print("LAN: could not detect local IP — run ipconfig and use http://<your-ip>:8000")
        return
    print(f"Phone / LAN dashboard: http://{ip}:{port}")
    print("  (Needs dashboard built — run scripts\\serve.bat or scripts\\mobile.bat first)")


def _fetch_health(port: int) -> dict | None:
    try:
        # Generous: /health probes optional services whose ports may black-hole.
        resp = httpx.get(f"{_base_url(port)}/api/v1/health", timeout=10.0)
        if resp.status_code == 200:
            return resp.json()
    except Exception as exc:
        # Not running is the expected answer here and `None` says so. Logged at
        # debug anyway: a probe that fails for a reason other than "nothing is
        # listening" (TLS, a proxy, a permission error) otherwise looks identical
        # to a stopped orchestrator, and that is an hour of somebody's afternoon.
        logger.debug("health probe on port %s failed: %s", port, exc)
    return None


# ---------------------------------------------------------------- start/stop


def cmd_start(args: argparse.Namespace) -> int:
    host = getattr(args, "host", "127.0.0.1")
    if _fetch_health(args.port):
        print(f"Already running on {_base_url(args.port, host)}")
        if host == "0.0.0.0":  # noqa: S104
            _print_lan_hint(args.port)
        return 0

    _DATA_DIR.joinpath("logs").mkdir(parents=True, exist_ok=True)
    out_log = _DATA_DIR / "logs" / "uvicorn.out"

    flags = 0
    if os.name == "nt":
        flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP

    with out_log.open("ab") as out:
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "agentmetry.api.main:app",
                "--host",
                host,
                "--port",
                str(args.port),
            ],
            cwd=str(_ORCH_ROOT),
            stdout=out,
            stderr=out,
            creationflags=flags,
        )
    _PID_FILE.parent.mkdir(parents=True, exist_ok=True)
    _PID_FILE.write_text(str(proc.pid), encoding="utf-8")

    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if _fetch_health(args.port):
            print(f"Agentmetry running on {_base_url(args.port, host)} (pid {proc.pid})")
            if host == "0.0.0.0":  # noqa: S104
                _print_lan_hint(args.port)
            return 0
        if proc.poll() is not None:
            print(f"Orchestrator exited early (code {proc.returncode}) - see {out_log}")
            return 1
        time.sleep(0.5)
    print(f"Started pid {proc.pid} but health did not respond in 20s - see {out_log}")
    return 1


def cmd_serve(args: argparse.Namespace) -> int:
    """Run the orchestrator in the foreground, logging to a file.

    This is the entry point autostart registers, and it exists because of a
    specific Windows failure. A background task must not flash a console window,
    which means `pythonw.exe` — and under `pythonw.exe` there is no console, so
    `sys.stdout` and `sys.stderr` are None. Uvicorn configures a logging handler
    against `sys.stdout` on startup and dies before serving a single request.
    The scheduled task ran, exited 1, and left no trace of why, which is the
    same shape of silent failure the spool had.

    So: point the streams at the same log `agentmetry start` uses, then run in
    the foreground. Foreground matters. A supervisor watching a process that
    forks and exits is watching the wrong process, and would never restart the
    one that actually died.
    """
    log_dir = _DATA_DIR / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    out_log = log_dir / "uvicorn.out"

    stream = out_log.open("a", buffering=1, encoding="utf-8", errors="replace")
    sys.stdout = stream
    sys.stderr = stream

    import uvicorn

    uvicorn.run("agentmetry.api.main:app", host=args.host, port=args.port)
    return 0


def cmd_stop(args: argparse.Namespace) -> int:
    if not _PID_FILE.exists():
        if _fetch_health(args.port):
            print("Running, but no pid file (started manually?) — stop that process directly.")
            return 1
        print("Not running.")
        return 0

    pid = _PID_FILE.read_text(encoding="utf-8").strip()
    if os.name == "nt":
        # Hard kill of the tree. Equivalent to closing the terminal today;
        # SQLite is crash-safe and pending approvals recover on next start.
        result = subprocess.run(
            ["taskkill", "/PID", pid, "/T", "/F"], capture_output=True, text=True
        )
        ok = result.returncode == 0 or "not found" in (result.stderr or "").lower()
    else:
        try:
            os.kill(int(pid), 15)
            ok = True
        except ProcessLookupError:
            ok = True
        except Exception:
            ok = False
    _PID_FILE.unlink(missing_ok=True)
    print(f"Stopped (pid {pid})." if ok else f"Could not stop pid {pid}.")
    return 0 if ok else 1


# -------------------------------------------------------------------- status


def cmd_status(args: argparse.Namespace) -> int:
    health = _fetch_health(args.port)
    if health is None:
        print(f"Agentmetry: not running ({_base_url(args.port)})")
        return 1

    print(f"Agentmetry: {health.get('status', '?')} on {_base_url(args.port)}")
    print(f"  Mode:   {health.get('mode', 'siem')}")
    audit = health.get("audit_export") or {}
    if audit:
        print(f"  Export: {'enabled' if audit.get('enabled') else 'disabled'} → {audit.get('path', '?')}")
    return 0


def _api_get_json(port: int, path: str, what: str, params: dict | None = None) -> dict | None:
    """GET an API route with this install's token, or print why not and return None.

    Every route but health has needed the per-install token since 0.9.3, and
    `stats` and `detections` were still calling without it. The 401 body was
    read as if it were the answer, so both printed an empty result over a trail
    with events and a critical detection in it. A refusal is now an error.
    """
    try:
        resp = httpx.get(
            f"{_api_base_url(port)}{path}",
            params=params,
            headers=_api_headers(),
            timeout=10.0,
        )
    except Exception:
        print(f"Not running - start Agentmetry first ({what} reads via the API).")
        return None
    if resp.status_code in (401, 403):
        print(
            f"The recorder refused the request (HTTP {resp.status_code}): this shell has no "
            "valid API token for it. Run it as the account that started the recorder, or "
            "set AGENTMETRY_API_KEY."
        )
        return None
    if resp.status_code >= 400:
        print(f"FAILED: HTTP {resp.status_code} from {path}")
        return None
    return resp.json()


def cmd_stats(args: argparse.Namespace) -> int:
    """Audit trail metrics over a window — dogfood weekly counts."""
    data = _api_get_json(args.port, "/api/v1/audit/stats", "stats", {"days": args.days})
    if data is None:
        return 1

    if not data.get("enabled", True):
        print("Audit export is disabled, so no events are recorded and stats are empty.")
        print("Set AGENTMETRY_AUDIT_EXPORT_ENABLED=1 and restart.")
        return 1

    days = data.get("window_days", args.days)
    print(f"Audit trail — last {days} day(s):")
    print(f"  Events:          {data.get('total_events', 0)}")
    print(f"  Sessions:        {data.get('sessions', 0)}")
    print(f"  Detections:      {data.get('detections', 0)}")
    print(f"  Denied:          {data.get('denied', 0)}")
    print(f"  DLP matches:     {data.get('dlp_matches', 0)}")
    print(f"  Tool policy:     {data.get('tool_policy_hits', 0)} hits / "
          f"{data.get('tool_policy_blocks', 0)} blocked")
    by_source = data.get("by_source") or {}
    if by_source:
        parts = ", ".join(f"{k}={v}" for k, v in by_source.items())
        print(f"  By source:       {parts}")
    last = data.get("last_event_utc")
    if last:
        print(f"  Last event:      {last}")
    return 0


def cmd_detections(args: argparse.Namespace) -> int:
    data = _api_get_json(
        args.port, f"/api/v1/audit/detections/{args.correlation_id}", "detections"
    )
    if data is None:
        return 1
    if not data.get("enabled", True):
        print("Audit export is disabled, so no sessions are recorded.")
        print("Set AGENTMETRY_AUDIT_EXPORT_ENABLED=1 and restart.")
        return 1
    detections = data.get("detections") or []
    if not detections:
        print(f"No detections for {args.correlation_id}.")
        return 0
    rule_width = max(len("Rule"), *(len(str(d.get("rule_id", ""))) for d in detections))
    severity_width = max(
        len("Severity"), *(len(str(d.get("severity", ""))) for d in detections)
    )
    print(f"{'Rule':<{rule_width}}  {'Severity':<{severity_width}}  Summary")
    print(f"{'-' * rule_width}  {'-' * severity_width}  {'-' * len('Summary')}")
    for detection in detections:
        print(
            f"{str(detection.get('rule_id', '')):<{rule_width}}  "
            f"{str(detection.get('severity', '')):<{severity_width}}  "
            f"{detection.get('summary', '')}"
        )
    return 0


def _triage_operator() -> str:
    from agentmetry.core.operator_identity import os_operator, stated

    return stated(os.environ.get("AGENTMETRY_OPERATOR_ID", "")) or os_operator()


def cmd_disposition(args: argparse.Namespace) -> int:
    """Close a detection from the shell, using the same API as the dashboard."""
    note = args.note.strip()
    if args.status in {"false_positive", "risk_accepted"} and not note:
        print(f"--note is required for {args.status}")
        return 1

    try:
        resp = httpx.post(
            f"{_api_base_url(args.port)}/api/v1/audit/detections/disposition",
            json={
                "correlation_id": args.correlation_id,
                "rule_id": args.rule_id,
                "status": args.status,
                "note": note,
                # The CLI runs as the person triaging; the orchestrator may not.
                "decided_by": args.decided_by or _triage_operator(),
            },
            headers=_api_headers(),
            timeout=10.0,
        )
    except Exception:
        print("Not running - start Agentmetry first (disposition writes via the API).")
        return 1

    if resp.status_code >= 400:
        try:
            detail = resp.json().get("detail")
        except Exception:
            detail = None
        print(f"FAILED — {detail or resp.text or f'HTTP {resp.status_code}'}")
        return 1

    current = resp.json().get("disposition", {})
    status = current.get("status", args.status)
    print(f"Disposition set: {args.correlation_id} {args.rule_id} -> {status}")
    return 0


def cmd_logs(args: argparse.Namespace) -> int:
    log = _DATA_DIR / "logs" / "orchestrator.log"
    if not log.exists():
        print(f"No log file yet at {log}")
        return 1

    def tail() -> list[str]:
        return log.read_text(encoding="utf-8", errors="replace").splitlines()[-args.lines:]

    for line in tail():
        print(line)
    if args.follow:
        seen = log.stat().st_size
        try:
            while True:
                time.sleep(1.0)
                size = log.stat().st_size
                if size > seen:
                    with log.open("r", encoding="utf-8", errors="replace") as f:
                        f.seek(seen)
                        print(f.read(), end="")
                    seen = size
        except KeyboardInterrupt:
            pass
    return 0


# ----------------------------------------------------------- backup/restore


def _iter_backup_files(repo_root: Path):
    for prefix in _BACKUP_PREFIXES:
        root = repo_root / prefix
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(repo_root).as_posix()
            parts = set(path.relative_to(root).parts[:-1])
            if parts & _BACKUP_EXCLUDE_DIRS:
                continue
            if path.suffix in _BACKUP_EXCLUDE_SUFFIXES:
                continue
            yield path, rel


def create_backup(repo_root: Path = _REPO_ROOT, out_path: Path | None = None) -> Path:
    """Zip the vault (runtime dirs included) and data stores.

    SQLite files are snapshotted via the backup API so a live orchestrator
    never yields a torn copy.
    """
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    if out_path is None:
        out_path = repo_root / "backups" / f"agentmetry-backup-{stamp}.zip"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    count = 0
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(
        out_path, "w", zipfile.ZIP_DEFLATED
    ) as zf:
        for path, rel in _iter_backup_files(repo_root):
            if path.suffix == ".db":
                snapshot = Path(tmp) / f"{count}-{path.name}"
                src = sqlite3.connect(str(path))
                try:
                    dst = sqlite3.connect(str(snapshot))
                    with dst:
                        src.backup(dst)
                    dst.close()
                finally:
                    src.close()
                zf.write(snapshot, rel)
            else:
                zf.write(path, rel)
            count += 1
    # ASCII only: Windows consoles often run cp1252.
    print(f"Backed up {count} files -> {out_path}")
    return out_path


def restore_backup(zip_path: Path, repo_root: Path = _REPO_ROOT) -> int:
    """Extract a backup over vault/ and data/. Zip-slip guarded."""
    allowed_roots = [(repo_root / prefix).resolve() for prefix in _BACKUP_PREFIXES]

    def _validated_target(name: str) -> Path:
        normalized = name.replace("\\", "/")
        target = (repo_root / normalized).resolve()
        # Resolved containment, not string prefixes: rejects vault/../evil.txt.
        if not any(root == target or root in target.parents for root in allowed_roots):
            raise ValueError(f"Backup member outside allowed roots: {name}")
        return target

    with zipfile.ZipFile(zip_path) as zf:
        members = [n for n in zf.namelist() if not n.endswith("/")]
        targets = {name: _validated_target(name) for name in members}  # validate all first
        for name, target in targets.items():
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(name) as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)
    print(f"Restored {len(members)} files from {zip_path}")
    return len(members)


def cmd_backup(args: argparse.Namespace) -> int:
    create_backup(out_path=Path(args.out) if args.out else None)
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    if _fetch_health(args.port):
        print("Refusing to restore while Agentmetry is running — run 'agentmetry stop' first.")
        return 1
    zip_path = Path(args.backup_zip)
    if not zip_path.exists():
        print(f"No such backup: {zip_path}")
        return 1
    # Safety net: snapshot current state before overwriting it.
    pre = create_backup(
        out_path=_REPO_ROOT / "backups" / f"pre-restore-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}.zip"
    )
    print(f"Current state saved to {pre}")
    restore_backup(zip_path)
    return 0


# --------------------------------------------------------- install/uninstall


def cmd_install(args: argparse.Namespace) -> int:
    """Register the orchestrator to start by itself and stay up.

    This used to be Windows-only, and used to start at logon with no restart
    policy, so a crashed recorder stayed dead until the next logon. Both are
    fixed. It is still opt-in: a persistent background process is the user's
    decision, and `doctor` only points at this command rather than running it.
    """
    from agentmetry.core.diagnostics import autostart

    current = autostart.status()
    # "Already configured" is the right answer only for a registration that
    # works. A broken one used to get the same reply, which sent the operator
    # to the command they had just run: doctor said run install, install said
    # already installed, and the recorder stayed down. Re-registering is how a
    # stale launch command gets repaired, so a failing task is exactly when
    # this must not short-circuit.
    if current.configured and current.healthy is not False:
        print(f"Already configured via {current.backend}: {current.detail}")
        return 0
    if current.configured:
        print(f"Re-registering a failing autostart ({current.backend}): {current.detail}")

    ok, message = autostart.install()
    print(message)
    if not ok:
        return 1
    print("The recorder now starts by itself. Check it with `agentmetry doctor`.")
    return 0


#: Agents this CLI can install for. Antigravity is absent on purpose: its hooks
#: live in ~/.gemini and are written by scripts/install_antigravity_hooks.ps1,
#: which has no Python equivalent. Listing it here and quietly doing nothing
#: would be the reporting failure this codebase keeps finding in itself.
_HOOK_INSTALLERS = ("cursor", "claude", "codex", "qwen", "kimi", "qoder", "codebuddy", "copilot")




def _cloud_cursor_cache(args: argparse.Namespace) -> int:
    """Record Cursor cloud-agent tool calls from the desktop app's local cache.

    No vendor key and no network call to Cursor: the calls are read from the
    state database the Cursor app keeps on this machine, read-only. See
    `core/audit/cursor_cloud_cache.py` for what that cache does and does not hold.
    """
    from agentmetry.core.audit.cursor_cloud_cache import STATE_FILE, default_db_path, import_cache
    from agentmetry.core.paths import data_dir
    from agentmetry.hooks.ingest import post_ingest

    db = Path(args.db).expanduser() if args.db else default_db_path()
    if db is None or not db.is_file():
        print(f"No Cursor state database at {db}. Is the Cursor desktop app installed here? (--db to point at one)")
        return 2

    def post(payload: dict) -> bool:
        # No spool: a call that did not land is simply not marked as recorded,
        # and the next run picks it up from the cache again.
        return post_ingest(payload, quiet=True, spool=False)

    result = import_cache(db, post=post, state_path=data_dir() / STATE_FILE, dry_run=args.dry_run)
    verb = "would record" if args.dry_run else "recorded"
    count = result.new if args.dry_run else result.posted
    print(f"cursor-cache: {result.agents} cloud agent conversation(s), {result.calls} finished tool call(s).")
    print(f"  {verb} {count}, already recorded {result.already_seen}, failed {result.failed}.")
    if result.skipped:
        print(f"  skipped: {dict(result.skipped)}")
    if result.tools:
        print("  by tool: " + ", ".join(f"{name} {n}" for name, n in result.tools.most_common()))
    return 1 if result.failed else 0


def cmd_cloud(args: argparse.Namespace) -> int:
    """Poll a vendor cloud-agent API once and record what it exposes.

    Everything this records passes through the same external ingest as the
    hooks: canonicalized server-side, hash-chained, detected against. The
    key comes from the environment (CURSOR_API_KEY, ANTHROPIC_COMPLIANCE_KEY)
    and is never logged.
    """
    import os

    if args.provider == "cursor-cache":
        return _cloud_cursor_cache(args)

    import httpx

    from agentmetry.core.audit.cloud_bridge import (
        fetch_claude_messages,
        fetch_claude_sessions,
        fetch_cursor_agents,
        fetch_cursor_runs,
        map_claude_messages,
        map_claude_session,
        map_cursor_agent,
        map_outbound_poll,
    )

    base = (args.url or "").strip() or None
    posted = 0

    def post(payload: dict) -> bool:
        nonlocal posted
        url = os.environ.get("AGENTMETRY_URL", "http://127.0.0.1:8000").rstrip("/")
        key = os.environ.get("AGENTMETRY_API_KEY", "")
        headers = {"Content-Type": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
        # A 429 is the ingest rate limit (#312). Unlike a hook, this importer
        # has no spool, so it waits as told and tries again rather than drop
        # the event.
        for _ in range(6):
            resp = httpx.post(f"{url}/api/v1/audit/ingest", json=payload, headers=headers, timeout=15)
            if resp.status_code != 429:
                break
            time.sleep(min(30.0, float(resp.headers.get("Retry-After", "1") or 1)))
        ok = resp.status_code < 300
        if ok:
            posted += 1
        else:
            print(f"  ingest refused ({resp.status_code}): {resp.text[:120]}")
        return ok

    if args.provider == "cursor":
        api_key = os.environ.get("CURSOR_API_KEY", "")
        if not api_key:
            print("CURSOR_API_KEY is not set.")
            return 2
        cursor_base = base or __import__("agentmetry.core.audit.cloud_bridge", fromlist=["CURSOR_DEFAULT_BASE"]).CURSOR_DEFAULT_BASE
        post(map_outbound_poll("cursor_cloud", "GET", f"{cursor_base.rstrip('/')}/v1/agents"))
        for agent in fetch_cursor_agents(api_key, cursor_base):
            runs = []
            if not args.skip_runs:
                try:
                    runs = fetch_cursor_runs(str(agent.get("id")), api_key, base or "https://api.cursor.com")
                except httpx.HTTPError as exc:
                    print(f"  runs fetch failed for {agent.get('id')}: {exc}")
            for payload in map_cursor_agent(agent, runs):
                post(payload)
        print(f"cursor: {posted} events recorded.")
        return 0

    if args.provider == "claude":
        api_key = os.environ.get("ANTHROPIC_COMPLIANCE_KEY", "")
        if not api_key:
            print("ANTHROPIC_COMPLIANCE_KEY is not set (a Compliance Access Key with read:compliance_user_data, not an admin key).")
            return 2
        kind = "remote" if args.remote else "local"
        claude_base = base or "https://api.anthropic.com"
        post(map_outbound_poll("claude_cloud", "GET", f"{claude_base.rstrip('/')}/v1/compliance/apps/sessions/{kind}"))
        sessions = fetch_claude_sessions(api_key, kind=kind, base=claude_base, limit=args.limit)
        for session in sessions[: args.limit]:
            post(map_claude_session(session))
            try:
                messages = fetch_claude_messages(api_key, kind, str(session.get("id")), base or "https://api.anthropic.com")
            except httpx.HTTPError as exc:
                print(f"  messages fetch failed for {session.get('id')}: {exc}")
                continue
            for payload in map_claude_messages(session, messages):
                post(payload)
        print(f"claude ({kind}): {posted} events recorded.")
        return 0

    print(f"unknown provider: {args.provider}")
    return 2


def _hooks_status() -> int:
    """Coverage as an exit code, for a deployment tool rather than a person.

    Intune Remediations, and every scheduled-check mechanism like it, want a
    detection script whose exit code is the answer. Parsing `doctor` output
    would work until somebody reworded a line, and a coverage check that breaks
    silently on a wording change is worse than no check.

    The contract:
      0  every agent present here is recorded, or none is installed
      1  at least one agent is present and not recorded, and installing helps
      2  coverage cannot be determined, and installing would not help

    2 is separate from 1 on purpose. A service profile sees no developer's
    configuration at all, so remediation there would run forever and fix
    nothing. Reporting it as compliant would be the lie this whole subsystem
    exists to prevent, so it is neither.
    """
    from agentmetry.core.diagnostics import hook_coverage

    if hook_coverage.profile_blind():
        print(
            "UNDETERMINABLE: running under a service profile. Hook configuration "
            "lives in each developer's profile and none is visible from here. "
            "Run this in the user's context, or name the developer's home with "
            "--user-profile-dir.",
            file=sys.stderr,
        )
        return 2

    states = hook_coverage.coverage()
    for line in hook_coverage.summary_lines(states):
        print(line.strip())

    uncovered = hook_coverage.uncovered(states)
    if uncovered:
        print(f"NEEDS REMEDIATION: {', '.join(uncovered)}")
        return 1
    print("COMPLIANT")
    return 0


def cmd_hooks(args: argparse.Namespace) -> int:
    """Install hook configs, defaulting to the agents actually on this machine.

    The default matters more than it looks. This is what a per-user deployment
    step runs at first logon, where nobody knows in advance which IDEs that
    developer uses. Installing for all seven would write configs for agents that
    are not there; installing for two would miss the ones they do use.
    """
    from agentmetry.core.audit import hook_bootstrap
    from agentmetry.core.diagnostics import hook_coverage

    if args.action == "install":
        # Before --managed too: a managed install would put the temporary path
        # into machine-wide policy files.
        reason = hook_bootstrap.ephemeral_environment()
        if reason:
            print(
                f"Not installing hooks: {reason}. That cache can be deleted at any "
                "time, and every hook would then fail (most agents silently stop "
                "recording; Copilot CLI blocks every tool call). Install Agentmetry "
                "somewhere that stays, then run this again:\n"
                "  uv tool install agentmetry   (or: pipx install agentmetry, or: pip install agentmetry)\n"
                "  agentmetry hooks install",
                file=sys.stderr,
            )
            return 1
    if getattr(args, "managed", False):
        return _hooks_managed(args)
    if args.action == "status":
        return _hooks_status()

    if hook_bootstrap.hook_target() == "none":
        print(
            "No way to reach ingest from here: no checkout, no frozen binary, no "
            "agentmetry-hook script. Installing hook configs now would write "
            "commands that cannot run.",
            file=sys.stderr,
        )
        return 1

    if args.agent:
        wanted = [a for a in args.agent if a in _HOOK_INSTALLERS]
        unknown = sorted(set(args.agent) - set(wanted))
        if unknown:
            print(f"No installer for: {', '.join(unknown)}", file=sys.stderr)
            return 2
    elif args.all:
        wanted = list(_HOOK_INSTALLERS)
    else:
        states = hook_coverage.coverage()
        wanted = [a for a in _HOOK_INSTALLERS if states.get(a) != hook_coverage.ABSENT]
        if not wanted:
            print("No supported agent found on this machine; nothing to install.")
            return 0

    failures = 0
    for agent in wanted:
        install = getattr(hook_bootstrap, f"install_{agent}_global_hooks", None)
        if install is None:
            print(f"  {agent}: no installer", file=sys.stderr)
            failures += 1
            continue
        try:
            path = install()
        except OSError as exc:
            print(f"  {agent}: FAILED ({exc})", file=sys.stderr)
            failures += 1
            continue
        if path is None:
            print(f"  {agent}: skipped", file=sys.stderr)
            failures += 1
        else:
            print(f"  {agent}: {path}")

    if "codex" in wanted and not failures:
        print("")
        print("codex: open Codex, run /hooks and approve the entries, or it")
        print("skips them silently and records nothing.")
    return 1 if failures else 0


def _hooks_managed(args: argparse.Namespace) -> int:
    """`hooks install|status --managed`: the vendors' admin-managed locations.

    Needs administrator rights to install (they are machine-wide files), which
    is the point: a developer cannot edit them. Run it as SYSTEM from Intune
    (deploy/intune in Agentmetry Enterprise) or from an elevated shell.
    """
    from agentmetry.core.audit import managed_hooks

    wanted = args.agent or list(managed_hooks.MANAGED_AGENTS)
    unknown = sorted(set(wanted) - set(managed_hooks.MANAGED_AGENTS))
    if unknown:
        print(f"No managed location for: {', '.join(unknown)} (supported: claude, cursor, codex)", file=sys.stderr)
        return 2
    if args.action == "status":
        states = {agent: managed_hooks.status(agent) for agent in wanted}
        for agent, state in states.items():
            print(f"  {agent:7} {state:8} {managed_hooks.managed_paths()[agent]}")
        return 0 if all(state == "managed" for state in states.values()) else 1
    failures = 0
    for agent in wanted:
        try:
            path = managed_hooks.install(agent, lock=args.lock)
        except PermissionError:
            print(f"  {agent}: needs administrator rights ({managed_hooks.managed_paths()[agent]})", file=sys.stderr)
            failures += 1
            continue
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"  {agent}: FAILED, nothing written ({exc})", file=sys.stderr)
            failures += 1
            continue
        print(f"  {agent}: {path}" + ("  (managed hooks only)" if args.lock else ""))
    return 1 if failures else 0


def cmd_hook(args: argparse.Namespace) -> int:
    """Forward one hook event. Present here for discoverability and docs.

    Hook configs should name the `agentmetry-hook` console script instead. This
    path imports the whole CLI module, including httpx, on a code path that runs
    once per tool call, and a hook has no reason to pay for that.
    """
    from agentmetry.hooks.ingest import main as ingest_main

    return ingest_main([args.app, "hook", args.event])


def cmd_uninstall(args: argparse.Namespace) -> int:
    from agentmetry.core.diagnostics import autostart

    current = autostart.status()
    if not current.configured:
        print(f"Nothing to remove ({current.backend}: {current.detail}).")
        return 0

    ok, message = autostart.remove()
    print(message)
    if not ok:
        return 1
    print(
        "Autostart removed. The hooks keep capturing whether or not the recorder "
        "is up, but events only reach the trail while it is running."
    )
    return 0


# ------------------------------------------------------------------- export


def _write_compliance_digest(from_date, to_date, args: argparse.Namespace) -> int:
    """Periodic governance summary — the artifact a reviewer files monthly."""
    import json

    from agentmetry.core.audit.compliance_digest import build_digest, render_markdown
    from agentmetry.core.audit.evidence_pack import default_export_path

    digest = build_digest(from_date, to_date)
    as_json = getattr(args, "json", False)

    if args.output:
        out = Path(args.output)
    else:
        out = default_export_path(from_date, to_date).with_name(
            f"digest-{from_date.isoformat()}_to_{to_date.isoformat()}"
            f".{'json' if as_json else 'md'}"
        )

    out.parent.mkdir(parents=True, exist_ok=True)
    body = (
        json.dumps(digest, indent=2, default=str) + "\n"
        if as_json
        else render_markdown(digest)
    )
    out.write_text(body, encoding="utf-8")

    activity = digest["activity"]
    oversight = digest["oversight"]
    print(f"Compliance digest -> {out}")
    print(
        f"  {activity['events']} events, {activity['sessions']} sessions, "
        f"{activity['tool_denials']} denials"
    )
    print(
        f"  {len(digest['findings'])} distinct finding(s); "
        f"{oversight['inferred']}/{oversight['approval_gates']} approvals inferred"
    )
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    from agentmetry.core.audit.evidence_pack import (
        build_evidence_pack,
        default_export_path,
        parse_date,
        write_evidence_pack,
    )

    digest_mode = getattr(args, "compliance_digest", False)
    if not args.evidence and not digest_mode:
        print(
            "Use: agentmetry export --evidence --from YYYY-MM-DD --to YYYY-MM-DD\n"
            "  or: agentmetry export --compliance-digest --from … --to …"
        )
        return 1
    if not args.date_from or not args.date_to:
        print("--from and --to are required (YYYY-MM-DD)")
        return 1

    try:
        from_date = parse_date(args.date_from)
        to_date = parse_date(args.date_to)
    except ValueError as exc:
        print(f"Invalid date: {exc}")
        return 1

    if digest_mode:
        return _write_compliance_digest(from_date, to_date, args)

    pack = build_evidence_pack(from_date, to_date)
    out = Path(args.output) if args.output else default_export_path(from_date, to_date)
    write_evidence_pack(pack, out)

    summary = pack.get("summary", {})
    print(f"Evidence pack -> {out}")
    print(
        f"  {summary.get('event_count', 0)} events, "
        f"{summary.get('sessions', 0)} sessions, "
        f"{summary.get('tool_calls', 0)} tool calls, "
        f"{summary.get('tool_denials', 0)} denials"
    )
    print(
        f"  {summary.get('approval_gates', 0)} approval gates "
        f"({summary.get('approvals_inferred', 0)} inferred), "
        f"{summary.get('detections', 0)} detections"
    )
    chain = pack["meta"].get("trail_chain", {})
    if chain.get("head_sha256"):
        print(f"  chain head: seq {chain.get('head_seq')} {chain['head_sha256'][:16]}…")
    print(f"  integrity: {pack['meta']['integrity_sha256'][:16]}…")
    return 0


def cmd_import_agt(args: argparse.Namespace) -> int:
    """Ingest a Microsoft Agent Governance Toolkit audit file into the trail.

    Import policy evidence and reported tool activity under distinct action types.
    """
    import os

    from agentmetry.core.audit.adapters.agt import agt_file_to_canonical
    from agentmetry.core.audit.trail_chain import append_chained_line
    from agentmetry.core.config import settings

    path = Path(args.path)
    if not path.is_file():
        print(f"No such file: {path}")
        return 1

    key: bytes | None = None
    raw_key = args.key or os.environ.get("AGENTMETRY_AGT_HMAC_KEY", "")
    if raw_key:
        key = raw_key.encode()

    result, events = agt_file_to_canonical(
        path,
        secret_key=key,
        host_id=args.host_id or settings.operator_id or "",
        fleet_id=settings.fleet_id or "",
    )

    if not result.ok:
        # Nothing is imported. Writing an unverified record into a hash-chained
        # trail would have the chain vouch for a claim nobody checked.
        print(f"FAILED — {result.message}")
        print("  Nothing imported. The trail does not launder unverified records.")
        return 1

    print(f"OK — {result.message}")
    if result.entries and not result.signatures_checked:
        print(
            "  Source authenticity unverified. Only content hashes and chain linkage "
            "were checked. Use AGENTMETRY_AGT_HMAC_KEY to verify HMAC with a trusted shared key."
        )

    if args.dry_run:
        print(f"  Dry run: {len(events)} event(s) would be appended.")
        from agentmetry.core.audit.detection.engine import run_detections

        detections = run_detections(events)
        for detection in detections:
            print(f"  [{detection.severity}] {detection.rule_id}: {detection.title}")
        if not detections:
            print("  No detections would fire on this session.")
        return 0

    trail = Path(settings.audit_export_path)
    for event in events:
        append_chained_line(trail, event)
    print(f"  Appended {len(events)} event(s) to {trail}")
    print("  Marked source.tier=external, app=agt: these are imported source records.")
    return 0


def cmd_prove(args: argparse.Namespace) -> int:
    """Produce or check a Merkle inclusion proof for one trail record.

    The point of the separate command is disclosure. Handing an auditor the
    trail to prove one tool call happened also hands them every other tool call,
    which is why "just send the log" is not an answer anyone likes giving. A
    proof is the one record plus about log2(n) sibling hashes.
    """
    import json

    from agentmetry.core.audit.trail_merkle import (
        InclusionProof,
        build_proof,
        merkle_root,
        record_root,
        verify_proof,
    )

    path = Path(args.path)

    if args.check:
        proof_path = Path(args.check)
        if not proof_path.is_file():
            print(f"No such proof file: {proof_path}")
            return 1
        try:
            proof = InclusionProof.from_dict(json.loads(proof_path.read_text(encoding="utf-8")))
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            print(f"Not a readable proof: {exc}")
            return 1
        expected = args.root
        if not expected and path.is_file():
            # At the proof's tree size, not the current one. The trail is
            # append-only and live, so today's root is not the root the proof
            # was issued against and comparing them fails for no useful reason.
            try:
                expected, _ = merkle_root(path, tree_size=proof.tree_size)
            except ValueError as exc:
                print(f"FAILED — {exc}")
                return 1
        ok, message = verify_proof(proof, expected_root=expected)
        print(("OK — " if ok else "FAILED — ") + message)
        if ok and not args.root:
            print(
                "  Supply --root with a value you recorded elsewhere to make this "
                "a real check; a trail can always vouch for itself."
            )
        return 0 if ok else 1

    if not path.is_file():
        print(f"No such file: {path}")
        return 1
    if args.record_root:
        result = record_root(path)
        print(f"Recorded merkle root {result['root']}")
        print(f"  tree size: {result['tree_size']}")
        print(f"  sidecar: {result['sidecar']}")
        return 0
    if args.seq is None:
        print("Give --seq N to prove a record, --record-root to store the root, "
              "or --check PROOF to verify one.")
        return 1

    try:
        proof = build_proof(path, args.seq)
    except ValueError as exc:
        print(str(exc))
        return 1

    payload = json.dumps(proof.to_dict(), indent=2)
    if args.out:
        Path(args.out).write_text(payload + "\n", encoding="utf-8")
        print(f"Wrote proof for seq {proof.seq} to {args.out}")
        print(f"  root: {proof.root_sha256}")
        print(f"  path length: {len(proof.path)} of tree size {proof.tree_size}")
    else:
        print(payload)
    return 0


def cmd_mcp(args: argparse.Namespace) -> int:
    """List the MCP servers the agents on this machine are wired to.

    The trail answers what an agent did. This answers what it was allowed to
    reach, which is the question asked first in every security review and the one
    a behavioural record cannot reconstruct after the fact.
    """
    from pathlib import Path as _Path

    from agentmetry.core.diagnostics.mcp_inventory import collect, summary_lines

    inv = collect(_Path(args.project).resolve() if args.project else _Path.cwd())
    for line in summary_lines(inv):
        print(line)
    from agentmetry.core.diagnostics.mcp_schema import schema_summary_lines

    for line in schema_summary_lines():
        print(line)

    if args.digest:
        # Safe to publish beside a trail anchor: it commits to the configured
        # surface without naming a single server.
        print(inv.digest())
    # Findings describe a risk posture, not a broken install, so they are
    # reported rather than turned into a non-zero exit that would break a
    # health check somebody wired into MDM.
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    """Check agent dependencies and offline execution declarations.

    A finding can exit 1 and an incomplete scan can exit 2. Unlike
    `mcp` and `posture`, which a health check runs in the background, this is
    run on purpose before something is installed, so a finding should stop the
    script that ran it. Preflight reports partial coverage with exit 2.
    """
    import json as _json
    from pathlib import Path as _Path

    if args.expected_sha256 is not None and args.wheel is None:
        print("--expected-sha256 requires --wheel PATH", file=sys.stderr)
        return 2
    if args.with_trail and args.preflight is None:
        print("--with-trail requires --preflight PATH", file=sys.stderr)
        return 2
    if args.wheel is not None:
        if args.target is not None or args.project is not None or args.known is not None:
            print("--wheel PATH cannot be combined with a target, --project or --known", file=sys.stderr)
            return 2
        from agentmetry.core.scanner.wheel import inspect_wheel

        report = inspect_wheel(_Path(args.wheel), expected_sha256=args.expected_sha256)
    elif args.preflight is not None:
        if args.target is not None or args.project is not None or args.known is not None:
            print("--preflight PATH cannot be combined with a target, --project or --known", file=sys.stderr)
            return 2
        from agentmetry.core.scanner.preflight import inspect_repository

        report = inspect_repository(_Path(args.preflight))
        if args.with_trail:
            from agentmetry.core.scanner.correlate import summarize_activity

            report.activity = summarize_activity(_Path(args.preflight).resolve())
    elif args.github is not None:
        if args.target is not None or args.project is not None or args.known is not None:
            print("--github OWNER/REPO[@REF] cannot be combined with a target, --project or --known", file=sys.stderr)
            return 2
        from agentmetry.core.scanner.github_preflight import FetchError, inspect_github

        try:
            report = inspect_github(args.github)
        except (FetchError, ValueError) as exc:
            print(f"--github failed: {exc}", file=sys.stderr)
            return 2
    else:
        from agentmetry.core.scanner.scan import run

        report = run(
            args.target,
            project=_Path(args.project).resolve() if args.project else _Path.cwd(),
            known_file=args.known,
        )
    if args.json:
        print(_json.dumps(report.to_json(), indent=2))
    else:
        for line in report.lines():
            print(line)
    return report.exit_code()


def cmd_posture(args: argparse.Namespace) -> int:
    """Report agent settings that take a human or a hook out of the loop.

    Exits 0 with findings by default, like `mcp`: a posture is a risk report, and
    a health check somebody wired into MDM should not fail on one. `--strict`
    turns any high finding into exit 1 for a pipeline that wants exactly that.
    """
    import json as _json
    from pathlib import Path as _Path

    from agentmetry.core.diagnostics.posture import HIGH, NOT_CHECKED, collect, summary_lines

    posture = collect(_Path(args.project).resolve() if args.project else _Path.cwd())
    if args.json:
        print(_json.dumps({
            "findings": [{**f.wire(), "why": f.why} for f in posture.sorted()],
            "counts": posture.counts(),
            "files_read": len(posture.files_read),
            "files_unreadable": len(posture.unreadable),
            "not_checked": sorted(NOT_CHECKED),
        }, indent=2))
    else:
        for line in summary_lines(posture):
            print(line)
    if args.strict and posture.counts()[HIGH]:
        return 1
    return 0


def cmd_otel(args: argparse.Namespace) -> int:
    """Receive Claude Code's native OpenTelemetry stream and record it.

    The other way in for Claude Code, with no hooks installed. It sees what ran,
    after it ran, so it records and detects but enforces nothing.
    """
    from agentmetry.core.audit import otel_ingest

    port = args.listen_port or otel_ingest.default_port()
    if args.print_mapping:
        for line in otel_ingest.mapping_lines():
            print(line)
        return 0
    if args.print_env:
        for line in otel_ingest.claude_env_lines(port, show_key=True):
            print(line)
        return 0

    # The receiver forwards through the hook client, which reads its target and
    # its command-text setting from the environment. Setting them here, in this
    # process only, is what makes --port and --keep-command mean the same thing
    # they mean everywhere else.
    orchestrator = _api_base_url(args.port)
    os.environ["AGENTMETRY_URL"] = orchestrator
    if args.keep_command:
        os.environ["AGENTMETRY_LOG_COMMANDS"] = "1"
    return otel_ingest.serve(port, orchestrator)


def cmd_anchor(args: argparse.Namespace) -> int:
    """Publish, list, or check the checkpoints that commit the trail externally.

    The chain and the Merkle root are both computed on the audited machine from
    the audited file, so an attacker who can rewrite one can rewrite all of them.
    A checkpoint is the escape: publish `(tree_size, root)` off-host and any later
    edit below that size stops matching. This command produces the commitment;
    where it goes is the operator's trust decision, not ours.
    """
    import json

    from agentmetry.core.audit.trail_anchor import (
        FileAnchorSink,
        anchor_path,
        build_checkpoint,
        coverage_lines,
        read_checkpoints,
        verify_anchors,
    )

    path = Path(args.path)
    if not path.is_file():
        print(f"No such file: {path}")
        return 1
    anchors = Path(args.anchors) if args.anchors else anchor_path(path)

    if args.show:
        checkpoints = read_checkpoints(anchors)
        if not checkpoints:
            print(f"No checkpoints in {anchors}")
            return 0
        print(f"{len(checkpoints)} checkpoint(s) in {anchors}")
        for cp in checkpoints:
            print(f"  {cp.timestamp}  size {cp.tree_size:>7}  root {cp.root_sha256[:16]}…")
        return 0

    if args.verify:
        coverage = verify_anchors(path, anchors)
        for line in coverage_lines(coverage):
            print(line.strip())
        return 0 if coverage.ok else 1

    try:
        checkpoint = build_checkpoint(path, host_id=args.host_id or "")
    except ValueError as exc:
        print(str(exc))
        return 1

    # --print emits without recording. The point is to hand the statement to a
    # sink we do not implement (a timestamp authority, a git commit, a log)
    # without also implying it was anchored here.
    if args.print_only:
        print(checkpoint.statement() if not args.json else json.dumps(checkpoint.to_dict(), indent=2))
        return 0

    try:
        receipt = FileAnchorSink(anchors).publish(checkpoint)
    except (ValueError, OSError) as exc:
        print(f"FAILED — {exc}")
        return 1

    print(f"Anchored {checkpoint.tree_size} record(s) at root {checkpoint.root_sha256}")
    print(f"  checkpoint: {receipt.ref} in {anchors}")
    print(f"  statement: {checkpoint.statement()}")
    # Phrased as a condition, not an assertion. With --anchors the log may
    # already be in a working copy of a protected remote, and telling an
    # operator who has done the work that they have not is how a correct
    # warning teaches people to ignore warnings.
    print(
        "  Until a copy of this log lives where this machine cannot write it, "
        "the commitment can be rewritten along with the trail."
    )
    return 0


def cmd_trail(args: argparse.Namespace) -> int:
    """`agentmetry trail rotate|segments`: archive the active trail file, or list segments."""
    from agentmetry.core.audit import trail_rotation
    from agentmetry.core.config import settings

    trail = Path(args.path or settings.audit_export_path)
    if args.trail_command == "rotate":
        target = trail_rotation.rotate(trail)
        if target is None:
            print(f"Nothing to rotate: {trail} is empty or has no chained records.")
            return 0
        print(f"Archived {trail.name} -> {target}")
        print("The chain continues in a new active file; `agentmetry verify --trail` covers both.")
        return 0
    entries = {entry["name"]: entry for entry in trail_rotation.manifest(trail)}
    for segment in trail_rotation.segments(trail):
        if not segment.is_file():
            print(f"  {segment.name:46} (active, not created yet)")
            continue
        entry = entries.get(segment.name)
        span = f"seq {entry['first_seq']}-{entry['last_seq']}" if entry else "active"
        print(f"  {segment.name:46} {segment.stat().st_size:>12,} bytes  {span}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    import json

    path = Path(args.path)
    from agentmetry.core.audit.trail_rotation import exists as _trail_exists

    # Right after a rotation the active file does not exist yet, and the trail
    # is only its archived segments.
    if not path.exists() and not (getattr(args, "trail", False) and _trail_exists(path)):
        print(f"No such file: {path}")
        return 1

    if getattr(args, "trail", False):
        from agentmetry.core.audit.trail_chain import verify_trail_file

        result = verify_trail_file(path)
        if result.ok:
            print(f"OK — {result.message}")
            if result.lines_total:
                print(
                    f"  lines: {result.lines_total} total, "
                    f"{result.lines_chained} chained, {result.lines_legacy} legacy"
                )
            if result.head_sha256:
                # Record this pair somewhere the audited agent cannot write
                # (a git commit, a note) — comparing it later is the only
                # defense against someone deleting the newest lines.
                print(f"  head: seq {result.head_seq}, sha256 {result.head_sha256}")

            from agentmetry.core.audit.trail_merkle import merkle_root

            root, size = merkle_root(path)
            if size:
                # The head proves the file is intact end to end. The root is
                # what lets a single event be proved later without handing over
                # the file, so it is the more useful of the two to publish.
                print(f"  merkle root: {root}")
                print(f"  tree size: {size} (rfc6962-sha256)")

            # Everything above was computed from the file being checked, which is
            # the file an attacker with host access would have rewritten. Anchor
            # coverage is the only part of this output that can contradict it, so
            # it prints even when there are no anchors — an operator who never
            # sees the sentence never learns the guarantee has a ceiling.
            from agentmetry.core.audit.trail_anchor import coverage_lines, verify_anchors

            # Which log this checks is what decides whether the check means
            # anything. Beside the trail, an attacker who rewrote one rewrote
            # the other. On a protected remote, the same comparison is the only
            # thing here they could not forge.
            from agentmetry.core.audit.trail_anchor import resolve_anchor_log

            anchor_log, source = resolve_anchor_log(path, getattr(args, "anchors", None))
            coverage = verify_anchors(path, anchor_log, local_only=(source == "default"))
            for line in coverage_lines(coverage):
                print(line)
            if source == "config" and not anchor_log.is_file():
                print(f"    AGENTMETRY_ANCHOR_LOG points at {anchor_log}, which does not exist")
            if coverage.tampering:
                # The chain printed OK several lines ago and it was telling the
                # truth: the file is internally consistent, because whoever
                # rewrote it made it so. Leaving that as the last word would let
                # a skimmer take the wrong verdict away, so restate it.
                print(
                    "FAILED — the chain is internally consistent but contradicts a "
                    "published anchor. The file was rewritten."
                )
                return 1
            if not coverage.ok:
                # Checkpoints exist and none of them cover this file. Worth
                # failing, because an operator who configured an anchor log
                # believes they are anchored. Not worth calling tampering:
                # nothing here contradicts the trail, and a trust command that
                # says "rewritten" about a clean file gets muted.
                print(
                    "FAILED — no checkpoint in this anchor log covers this trail. "
                    "Check AGENTMETRY_ANCHOR_LOG, or anchor this file."
                )
                return 1
            return 0
        print(f"FAILED — {result.message}")
        if result.first_bad_line:
            print(f"  first bad line: {result.first_bad_line}")
        return 1

    from agentmetry.core.audit.evidence_pack import verify_evidence_pack

    try:
        pack = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"Invalid JSON: {exc}")
        return 1

    ok, message = verify_evidence_pack(pack)
    if ok:
        print(f"OK — {message}")
        meta = pack.get("meta", {})
        print(
            f"  {meta.get('date_from')} .. {meta.get('date_to')}  "
            f"schema {meta.get('schema_version')}"
        )
        return 0
    print(f"FAILED — {message}")
    return 1


def cmd_replay(args: argparse.Namespace) -> int:
    sys.path.insert(0, str(_ORCH_ROOT))
    from agentmetry.core.audit.replay import format_timeline, read_trail_events
    from agentmetry.core.config import settings

    thread_id = args.thread_id.strip()
    if not thread_id:
        print("thread_id is required")
        return 1
    trail = Path(getattr(args, "trail", "") or settings.audit_export_path)
    rows = read_trail_events(trail, thread_id)
    if not rows:
        from agentmetry.core.bus.outbox import get_outbox

        rows = get_outbox().read_by_thread_id(thread_id)
    print(format_timeline(rows, thread_id=thread_id))
    return 0 if rows else 1


def cmd_canary(args: argparse.Namespace) -> int:
    """Plant, list or remove local decoy credentials."""
    sys.path.insert(0, str(_ORCH_ROOT))
    from agentmetry.core import canary

    command = args.canary_command
    if command == "list":
        planted = canary.list_planted()
        if not planted:
            print("no decoys planted (run `agentmetry canary plant`)")
            return 0
        for d in planted:
            print(f"{d['name']:<28} {d['kind']:<4} {d['where']}")
            status = "pending recovery since" if d.get("pending") else "planted"
            print(f"{'':<28} rule {d['rule_id']}  {status} {d['created_at']}")
        return 0

    if command in ("remove", "forget"):
        name = (args.name or "").strip()
        if not name:
            print(f"{command} needs the decoy name (see `agentmetry canary list`)")
            return 1
        record = canary.remove(name) if command == "remove" else canary.forget(name)
        verb = "removed" if command == "remove" else "forgot"
        print(f"{verb} {record['name']} ({record['where']})")
        return 0

    project = Path(args.project) if args.project else None
    record = canary.plant(
        kind=args.kind, scope=args.scope, project=project, name=args.decoy_name
    )
    print(f"planted {record['name']}")
    print(f"  where   {record['where']}")
    print(f"  rule    {record['rule_id']} (merged into the DLP ruleset)")
    print(f"  remove  agentmetry canary remove {record['name']}")
    print()
    print("A critical DLP finding requires the literal decoy value in observed input.")
    return 0


def cmd_dogfood(args: argparse.Namespace) -> int:
    """Score the dogfood period, or start the clock.

    The beta gate is four consecutive green weeks. It went unstarted for weeks
    because checking a week meant a twenty-minute manual pass, so it never got
    checked. This makes the question cheap enough to actually ask.
    """
    sys.path.insert(0, str(_ORCH_ROOT))
    from agentmetry.core.audit.dogfood import assess, read_marker, render, start_clock

    if getattr(args, "start", False):
        existing = read_marker()
        if existing and not getattr(args, "restart", False):
            print(f"Clock already started {existing['started_utc']}. "
                  "Use --restart to reset it, which discards the current run.")
            return 1
        from agentmetry.core.config import settings

        marker = start_clock(operator=settings.operator_id)
        print(f"Dogfood clock started {marker['started_utc']}.")
        print("Check progress any time with: agentmetry dogfood")
        return 0

    report = assess()
    print(render(report))
    # Exit non-zero only when a *finished* week failed, so this can be run as a
    # weekly check without crying wolf on day one for the crime of not yet
    # having four weeks of history.
    return 1 if any(w.complete and not w.green for w in report.weeks) else 0


def cmd_benchmark(args: argparse.Namespace) -> int:
    """Replay the recorded detection corpus and score the rules.

    Exists so the product's central claim is checkable rather than asserted.
    Anyone can clone this repo and run it: which rules fired on which recorded
    sessions, and how many times they fired on benign ones. A false-positive
    count you publish is worth more than a detection count you assert.
    """
    sys.path.insert(0, str(_ORCH_ROOT))
    from agentmetry.core.audit.detection.benchmark import render_report, run_benchmark

    report = run_benchmark(getattr(args, "corpus", None))
    print(render_report(report))
    return 0 if report.passed else 1


def cmd_demo(args: argparse.Namespace) -> int:
    """Replay an attack session through the real ingest path, then tamper with it."""
    from agentmetry.demo import run

    return run(args.scenario, fast=args.fast)


def cmd_doctor(args: argparse.Namespace) -> int:
    """SIEM preflight: manifests, trail chain, orchestrator health, hooks."""
    sys.path.insert(0, str(_ORCH_ROOT))
    from agentmetry.core.diagnostics.doctor import print_report, run_doctor

    # `agentmetry --port N doctor` used to probe the configured ingest URL
    # (8000 by default) and report on whatever answered there. The port given
    # on the command line names the recorder to check; with no port given, the
    # configured URL still decides.
    port = getattr(args, "port", 8000)
    recorder_url = _api_base_url(port) if port != 8000 else ""
    report = run_doctor(
        fix_drivers=getattr(args, "fix", False),
        full_trail=getattr(args, "full", False),
        recorder_url=recorder_url,
    )
    print_report(report, as_json=getattr(args, "json", False))
    return report.exit_code


# ---------------------------------------------------------------------- main


def main(argv: list[str] | None = None) -> int:
    # A Windows console defaults to cp1252 and cannot encode the dashes this CLI
    # prints, so `verify --trail` rendered as "OK ? 422 chained line(s)". That is
    # the flagship trust command; it must not look broken on the primary dogfood
    # platform. Same guard as agentmetry/demo.py.
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except Exception:  # noqa: S110  # pragma: no cover - host console dependent
        # The one swallow with nowhere to swallow into: this runs before logging
        # is configured, and the failure means the console cannot render UTF-8,
        # which is also why a log line about it would not render. The fallback is
        # the console's own encoding, which is what would have happened without
        # the call.
        pass

    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] == "mcp-proxy":
        # Dispatched before argparse: everything after `--` is the server's
        # own command line and must reach it untouched.
        from agentmetry.hooks.mcp_proxy import main as proxy_main

        return proxy_main(raw[1:])

    parser = argparse.ArgumentParser(
        prog="agentmetry",
        description="Agentmetry local ops. New here? Start with `agentmetry demo`.",
    )
    _add_dir_flags(parser)
    from agentmetry.core.version import __version__

    parser.add_argument("--version", action="version", version=f"agentmetry {__version__}")
    parser.add_argument("--port", type=int, default=8000)
    sub = parser.add_subparsers(dest="command", required=True)
    # First, so it heads the help: it is the one command that needs nothing set up.
    from agentmetry.demo import add_arguments as _demo_arguments

    _demo_arguments(
        sub.add_parser(
            "demo",
            help="watch an agent get caught and the record refuse a rewrite (in-process, nothing kept)",
        )
    )

    sub.add_parser("stop", help="stop the orchestrator")
    start = sub.add_parser("start", help="start the orchestrator (detached)")
    _add_dir_flags(start)
    start.add_argument(
        "--host",
        default="127.0.0.1",
        help="bind address — use 0.0.0.0 for phone/LAN access (default: 127.0.0.1)",
    )
    serve = sub.add_parser(
        "serve",
        help="run the orchestrator in the foreground (what autostart registers)",
    )
    _add_dir_flags(serve)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    hooks = sub.add_parser(
        "hooks",
        help="install IDE hook configs for the agents on this machine",
    )
    _add_dir_flags(hooks)
    hooks.add_argument(
        "action",
        choices=("install", "status"),
        help=(
            "install writes hook configs; status reports coverage and exits "
            "0 compliant, 1 needs remediation, 2 undeterminable"
        ),
    )
    hooks.add_argument(
        "--managed",
        action="store_true",
        help="use each vendor's admin-managed, machine-wide location (claude, cursor, codex, copilot); needs admin",
    )
    hooks.add_argument(
        "--lock",
        action="store_true",
        help="with --managed: also allow only managed hooks (Claude allowManagedHooksOnly, "
             "Codex allow_managed_hooks_only); user and project hooks stop running",
    )
    hooks.add_argument(
        "--agent",
        action="append",
        default=[],
        help="install only this agent (repeatable). Default: every supported agent present here",
    )
    hooks.add_argument(
        "--all",
        action="store_true",
        help="install for every supported agent, present on this machine or not",
    )

    hook = sub.add_parser(
        "hook",
        help="forward one IDE hook event to ingest (see also the agentmetry-hook script)",
    )
    hook.add_argument("app", help="cursor | claude | codex | antigravity | qwen | kimi | qoder | codebuddy")
    hook.add_argument("event", help="the IDE's event name, e.g. PreToolUse")

    sub.add_parser("status", help="orchestrator health and audit export status")
    stats = sub.add_parser("stats", help="audit trail metrics for dogfood (events, detections)")
    stats.add_argument("--days", type=int, default=7)
    cloud = sub.add_parser("cloud", help="record what a vendor cloud-agent API exposes (Cursor, Claude)")
    cloud.add_argument("provider", choices=("cursor", "claude", "cursor-cache"))
    cloud.add_argument("--db", default="", help="cursor-cache: Cursor state database (default: the desktop app's)")
    cloud.add_argument("--dry-run", action="store_true", help="cursor-cache: count what would be recorded, post nothing")
    cloud.add_argument("--url", default="", help="vendor API base override")
    cloud.add_argument("--limit", type=int, default=10, help="max sessions/agents per poll")
    cloud.add_argument("--skip-runs", action="store_true", help="cursor: agents only, skip per-run fetch")
    cloud.add_argument("--remote", action="store_true", help="claude: the Compliance API's remote sessions instead of local ones (not Claude Code on the web, which that API excludes)")
    detections = sub.add_parser("detections", help="list detections for one session")
    detections.add_argument("correlation_id", help="correlation_id / session id")
    disposition = sub.add_parser("disposition", help="close an audit detection from the shell")
    disposition.add_argument("correlation_id", help="session/correlation id that owns the detection")
    disposition.add_argument("rule_id", help="detection rule id to close")
    disposition.add_argument("--status", required=True, choices=_CLOSING_DISPOSITIONS)
    disposition.add_argument("--note", default="")
    disposition.add_argument("--decided-by", default="")
    logs = sub.add_parser("logs", help="tail the orchestrator log")
    logs.add_argument("-n", "--lines", type=int, default=50)
    logs.add_argument("-f", "--follow", action="store_true")
    backup = sub.add_parser("backup", help="zip vault + data stores")
    backup.add_argument("--out", default=None)
    restore = sub.add_parser("restore", help="restore a backup (server must be stopped)")
    restore.add_argument("backup_zip")
    sub.add_parser(
        "install",
        help="keep the recorder running: at-logon start plus restart on failure",
    )
    sub.add_parser("uninstall", help="remove the autostart registration")
    export = sub.add_parser("export", help="export audit artifacts")
    export.add_argument(
        "--evidence", action="store_true",
        help="build EU AI Act-oriented evidence pack (JSON)",
    )
    export.add_argument(
        "--compliance-digest", dest="compliance_digest", action="store_true",
        help="periodic governance summary for control review (Markdown)",
    )
    export.add_argument(
        "--json", action="store_true",
        help="with --compliance-digest: emit JSON instead of Markdown",
    )
    export.add_argument("--from", dest="date_from", metavar="DATE", required=False)
    export.add_argument("--to", dest="date_to", metavar="DATE", required=False)
    export.add_argument(
        "-o", "--output", default=None,
        help="output path (default: exports/ beside the trail; in a checkout with a vault, vault/30-Archive/exports/)",
    )
    import_agt = sub.add_parser(
        "import-agt",
        help="ingest a Microsoft Agent Governance Toolkit audit file into the trail",
    )
    import_agt.add_argument("path", help="AGT FileAuditSink JSONL")
    import_agt.add_argument(
        "--key", default=None,
        help="HMAC secret key, to verify signatures as well as hashes "
             "(or AGENTMETRY_AGT_HMAC_KEY)",
    )
    import_agt.add_argument("--host-id", dest="host_id", default="", help="host to attribute events to")
    import_agt.add_argument(
        "--dry-run", dest="dry_run", action="store_true",
        help="verify and show what would fire, without writing to the trail",
    )
    prove = sub.add_parser(
        "prove",
        help="Merkle inclusion proof for one trail record (prove an event without the file)",
    )
    prove.add_argument("path", help="JSONL trail file")
    prove.add_argument("--seq", type=int, default=None, help="record sequence number to prove")
    prove.add_argument("-o", "--out", default=None, help="write the proof JSON here")
    prove.add_argument("--check", metavar="PROOF", default=None, help="verify a proof file")
    prove.add_argument(
        "--root", default=None,
        help="with --check: the root you recorded elsewhere. Without it a trail vouches for itself.",
    )
    prove.add_argument(
        "--record-root", dest="record_root", action="store_true",
        help="recompute the root and store it in the chain sidecar",
    )
    anchor = sub.add_parser(
        "anchor",
        help="publish a checkpoint committing the trail somewhere the host cannot rewrite",
    )
    anchor.add_argument("path", help="JSONL trail file")
    anchor.add_argument(
        "--anchors", default=None,
        help="anchor log to append to (default: <trail>.anchors.jsonl)",
    )
    anchor.add_argument(
        "--print", dest="print_only", action="store_true",
        help="print the checkpoint statement without recording it, to hand to an external sink",
    )
    anchor.add_argument("--json", action="store_true", help="with --print: emit JSON, not one line")
    anchor.add_argument("--show", action="store_true", help="list recorded checkpoints")
    anchor.add_argument(
        "--verify", action="store_true",
        help="recompute each checkpoint's root from the trail and compare",
    )
    anchor.add_argument("--host-id", dest="host_id", default="", help="identity to stamp on the checkpoint")
    mcp = sub.add_parser(
        "mcp", help="list MCP servers configured for the agents on this machine"
    )
    mcp.add_argument("--project", default=None, help="project root to include (default: cwd)")
    mcp.add_argument(
        "--digest", action="store_true",
        help="also print the config digest, which names no server and is safe to publish",
    )
    posture = sub.add_parser(
        "posture", help="report agent settings that skip approval prompts or turn hooks off"
    )
    posture.add_argument("--project", default=None, help="project root to include (default: cwd)")
    posture.add_argument("--json", action="store_true", help="print findings as JSON")
    posture.add_argument(
        "--strict", action="store_true", help="exit 1 when any high-severity finding is present",
    )
    scan = sub.add_parser(
        "scan",
        help="check agent dependencies or inventory what a repository can launch",
    )
    scan.add_argument(
        "target", nargs="?", default=None,
        help="a file or folder (skills, rules, a saved tools/list), npm:NAME or pypi:NAME; "
        "omit to scan the MCP servers configured on this machine and the agent "
        "instruction files in Downloads, on the Desktop and in the home folder",
    )
    scan.add_argument("--project", default=None, help="project root whose MCP config to include (default: cwd)")
    scan.add_argument("--known", default=None, help="file of extra known package names, one per line (npm:/pypi: or bare)")
    scan_mode = scan.add_mutually_exclusive_group()
    scan_mode.add_argument("--preflight", metavar="PATH", help="inventory repository execution declarations")
    scan_mode.add_argument("--github", metavar="OWNER/REPO[@REF]", help="inventory execution declarations of a GitHub repo at a pinned commit, read-only via the API")
    scan_mode.add_argument("--wheel", metavar="PATH", help="inspect Python startup declarations in a local wheel")
    scan.add_argument("--expected-sha256", metavar="HEX", help="compare a local wheel with a SHA-256 you supply")
    scan.add_argument("--with-trail", action="store_true",
                      help="with --preflight: join the report with recorded activity under that path (counts and rule names only)")
    scan.add_argument("--json", action="store_true", help="print the report as JSON")
    otel = sub.add_parser(
        "otel", help="receive Claude Code's native OpenTelemetry stream (no hooks needed)"
    )
    otel.add_argument(
        "--listen-port", type=int, default=None,
        help="port on 127.0.0.1 to receive OTLP on (default AGENTMETRY_OTEL_PORT or 4318)",
    )
    otel.add_argument(
        "--keep-command", action="store_true",
        help="keep scrubbed command text, as AGENTMETRY_LOG_COMMANDS=1 does for hooks",
    )
    otel.add_argument(
        "--print-mapping", action="store_true",
        help="list which events are mapped, counted, or unmapped, and exit",
    )
    otel.add_argument(
        "--print-env", action="store_true",
        help="print the environment Claude Code needs to send here, and exit",
    )
    dashboard = sub.add_parser(
        "dashboard", help="open the dashboard signed in (the browser never gets the API key)"
    )
    dashboard.add_argument(
        "--dev-server", action="store_true",
        help="land on the Next dev server (http://localhost:3000) instead of the served dashboard",
    )
    dashboard.add_argument("--no-browser", action="store_true", help="print the one-time link instead of opening it")
    # Listed for --help; `main` hands it to the proxy before parsing.
    sub.add_parser("mcp-proxy", help="run an MCP server behind Agentmetry: agentmetry mcp-proxy -- <server command>")
    trail = sub.add_parser("trail", help="rotate the hash-chained trail, or list its segments")
    trail.add_argument("trail_command", choices=("rotate", "segments"))
    trail.add_argument("--path", default="", help="trail to act on (default: the configured trail)")
    verify = sub.add_parser("verify", help="verify evidence pack or JSONL trail chain")
    verify.add_argument(
        "path",
        help="evidence JSON file, or JSONL trail with --trail",
    )
    verify.add_argument(
        "--trail",
        action="store_true",
        help="verify the hash chain on an audit JSONL file and report anchor coverage",
    )
    verify.add_argument(
        "--anchors",
        default=None,
        help="with --trail: check against this anchor log instead of the one beside "
             "the trail. Point it at an off-host copy; a local one can be rewritten "
             "by whoever rewrote the trail.",
    )
    doctor = sub.add_parser(
        "doctor", help="SIEM preflight (manifests, trail chain, health, hooks)"
    )
    _add_dir_flags(doctor)
    doctor.add_argument(
        "--json",
        action="store_true",
        help="the report as JSON, for a deployment script: exit_code, "
        "orchestrator_reachable, hooks, policy and findings",
    )
    doctor.add_argument(
        "--full",
        action="store_true",
        help="walk the whole trail chain and its anchors, however long it takes; by default "
        "a trail over 32 MB has only its newest 5000 records checked",
    )
    doctor.add_argument(
        "--fix",
        action="store_true",
        help="rewrite drivers.json to portable {PYTHON}/{VAULT_PATH} tokens",
    )
    benchmark = sub.add_parser(
        "benchmark",
        help="replay the recorded detection corpus and score the rules",
    )
    benchmark.add_argument(
        "--corpus",
        type=Path,
        default=None,
        help="corpus directory (default: the corpus shipped inside the package)",
    )
    dogfood = sub.add_parser(
        "dogfood", help="score the four-week dogfood gate, or start the clock"
    )
    dogfood.add_argument("--start", action="store_true", help="start the clock today")
    dogfood.add_argument(
        "--restart", action="store_true", help="with --start, discard the current run"
    )
    replay = sub.add_parser("replay", help="ASCII timeline of audit events for one run")
    replay.add_argument("thread_id", help="correlation_id / session id to replay from audit trail")
    replay.add_argument("--trail", default="", help="trail to read (default: the configured trail)")
    canary = sub.add_parser(
        "canary",
        help="plant local decoy credentials whose use is a finding (opt-in, reversible)",
    )
    canary.add_argument(
        "canary_command",
        choices=("plant", "list", "remove", "forget"),
        help="plant a decoy, list what is planted, remove one (restores the file), or "
             "forget one whose file was edited by hand",
    )
    canary.add_argument(
        "name", nargs="?", default="", help="decoy name, for remove / forget"
    )
    canary.add_argument(
        "--kind",
        choices=("aws", "env"),
        default="aws",
        help="aws: a fake profile in ~/.aws/credentials; env: a canary line in a project .env",
    )
    canary.add_argument(
        "--scope",
        choices=("home", "project"),
        default="home",
        help="where to plant it (an aws decoy is always home; an env decoy needs project)",
    )
    canary.add_argument(
        "--project", type=Path, default=None, help="project directory for an env decoy"
    )
    canary.add_argument(
        "--name", dest="decoy_name", default="", help="name this decoy instead of the default"
    )

    args = parser.parse_args(argv)
    _apply_dir_flags(args)
    _apply_managed_policy(args)
    handlers = {
        "demo": cmd_demo,
        "start": cmd_start,
        "serve": cmd_serve,
        "stop": cmd_stop,
        "hooks": cmd_hooks,
        "hook": cmd_hook,
        "status": cmd_status,
        "stats": cmd_stats,
        "cloud": cmd_cloud,
        "detections": cmd_detections,
        "disposition": cmd_disposition,
        "logs": cmd_logs,
        "backup": cmd_backup,
        "restore": cmd_restore,
        "install": cmd_install,
        "uninstall": cmd_uninstall,
        "export": cmd_export,
        "verify": cmd_verify,
        "trail": cmd_trail,
        "prove": cmd_prove,
        "anchor": cmd_anchor,
        "mcp": cmd_mcp,
        "posture": cmd_posture,
        "scan": cmd_scan,
        "dashboard": cmd_dashboard,
        "otel": cmd_otel,
        "import-agt": cmd_import_agt,
        "doctor": cmd_doctor,
        "benchmark": cmd_benchmark,
        "dogfood": cmd_dogfood,
        "replay": cmd_replay,
        "canary": cmd_canary,
    }
    return handlers[args.command](args)
