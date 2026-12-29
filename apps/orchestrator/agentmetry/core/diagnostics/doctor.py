"""Agentmetry doctor - SIEM preflight (manifests, trail chain, hooks, health).

Vault/drivers checks are optional-runtime extras and can only warn.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from agentmetry.core.config import settings
from agentmetry.core.diagnostics.driver_paths import (
    default_python,
    entry_has_absolute_paths,
    normalize_drivers_file,
    orchestrator_root,
    resolve_driver_entry,
)
from agentmetry.core.drivers.spec import DriverSpec

Severity = Literal["ok", "warn", "fail"]


@dataclass
class Finding:
    severity: Severity
    code: str
    message: str


@dataclass
class DoctorReport:
    findings: list[Finding] = field(default_factory=list)
    #: Facts for `doctor --json`, set by the checks that establish them. A
    #: deployment script reads these rather than the sentences, which get
    #: reworded, and a compliance check that breaks on a wording change fails
    #: silently.
    hooks: dict[str, str] = field(default_factory=dict)
    hook_profile: str = ""
    orchestrator_reachable: bool = False
    policy_locked: list[str] = field(default_factory=list)
    policy_pinned: list[str] = field(default_factory=list)
    policy_rejected: list[str] = field(default_factory=list)
    #: Newest event per configured agent, and the configured agents with none
    #: in the observed window. Configured is a file check; these are not.
    hooks_last_seen: dict[str, str | None] = field(default_factory=dict)
    hooks_silent: list[str] = field(default_factory=list)
    #: Agents present here that no adapter records (hook_coverage.UNRECORDABLE).
    #: Kept apart from `hooks`, whose vocabulary promises an install can fix it.
    hooks_unrecordable: list[str] = field(default_factory=list)
    #: Recent unrecognised hook names recorded by hooks (name + source only,
    #: never payload), so miswired or renamed hook events surface in doctor.
    hooks_unrecognised: list[dict[str, object]] = field(default_factory=list)
    #: The trail the recorder answering on the configured port writes, when it
    #: is not this install's. Checks that read install-local state then describe
    #: this install, not the recorder that is running (#340).
    other_install_trail: str = ""
    #: `full` walked the chain from genesis; `tail` checked the newest records
    #: of a trail too large to walk inside a health check (#366).
    trail_scope: str = ""

    def ok(self, code: str, message: str) -> None:
        self.findings.append(Finding("ok", code, message))

    def warn(self, code: str, message: str) -> None:
        self.findings.append(Finding("warn", code, message))

    def fail(self, code: str, message: str) -> None:
        self.findings.append(Finding("fail", code, message))

    @property
    def exit_code(self) -> int:
        if any(f.severity == "fail" for f in self.findings):
            return 1
        return 0


def _same_path(a: str, b: str) -> bool:
    try:
        return os.path.normcase(str(Path(a).resolve())) == os.path.normcase(str(Path(b).resolve()))
    except (OSError, ValueError):
        return a == b


def _check_health_endpoint(report: DoctorReport, base_url: str = "") -> None:
    """Is the orchestrator up? A recorder that is not running records nothing.

    It also asks whose recorder it is. A second install on the same machine, a
    `pip install` beside a checkout, finds the checkout's recorder on the port
    and used to report on its own empty data directory as if it were that
    recorder's: a false FAIL that the token Codex needs was missing (#340).
    """
    import urllib.request

    url = (base_url or settings.audit_ingest_url).rstrip("/") + "/api/v1/health"
    try:
        with urllib.request.urlopen(url, timeout=2) as resp:  # noqa: S310
            if resp.status != 200:
                report.warn("orchestrator_up", f"Orchestrator returned HTTP {resp.status} at {url}")
                return
            body = resp.read()
    except Exception:
        report.warn(
            "orchestrator_up",
            f"Orchestrator not reachable at {url} - start it with `agentmetry start`",
        )
        return
    report.orchestrator_reachable = True
    report.ok("orchestrator_up", f"Orchestrator responding at {url}")
    try:
        theirs = str(json.loads(body)["audit_export"]["path"] or "")
    except (ValueError, KeyError, TypeError):
        return
    ours = str(settings.audit_export_path)
    if theirs and not _same_path(theirs, ours):
        report.other_install_trail = theirs
        report.warn(
            "other_install",
            f"The recorder at {url} writes {theirs}, not this install's {ours}, so it belongs "
            "to a different install. The checks below that read this install's files describe "
            "this install, not that recorder. Run doctor from the install that started it.",
        )


def _host_only(text: str) -> str:
    """URLs reduced to scheme and host: an inbox URL carries its token in the path,
    and doctor output gets pasted into bug reports."""
    import re

    return re.sub(r"(https?://[^/\s?#]+)[^\s]*", r"\1/...", text)


def _check_forwarding(report: DoctorReport, base_url: str = "") -> None:
    """Is every SIEM or webhook destination accepting what the trail sends?

    Since a 401, 403, 404 or 407 holds the forward cursor instead of
    dead-lettering, a revoked token stops delivery until someone fixes it, and
    only the log and the status API said so. `doctor` is where an operator
    looks, so the stall is reported here. Asked only of this install's own
    recorder, with this install's token; a recorder that cannot be asked is
    already reported by the health check.
    """
    import urllib.request

    from agentmetry.core import api_token

    if not report.orchestrator_reachable or report.other_install_trail:
        return
    token = settings.api_key.strip() or api_token.read_token()
    if not token:
        return
    url = (base_url or settings.audit_ingest_url).rstrip("/") + "/api/v1/audit/status"
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=3) as resp:  # noqa: S310
            forwarding = json.loads(resp.read()).get("forwarding") or {}
    except Exception:  # noqa: BLE001 - a diagnostic, never the reason doctor fails
        return
    for name, state in sorted(forwarding.items()):
        if not isinstance(state, dict):
            continue
        if state.get("failing_since"):
            seconds = int(state.get("failing_for_seconds") or 0)
            report.warn(
                "forwarding",
                f"Forwarding to {name} has been failing for {seconds} s: {_host_only(state.get('last_error') or 'no detail')}. "
                "Nothing is lost: the trail keeps every event and delivery resumes from the same record.",
            )
        elif state.get("dead_lettered"):
            report.warn(
                "forwarding",
                f"{name} refused {state['dead_lettered']} event(s) since start; they are in its "
                "deadletter file beside the trail's forward cursors",
            )
        else:
            report.ok("forwarding", f"{name} accepting, {state.get('forwarded', 0)} event(s) forwarded")


#: Bind addresses that keep the API on this machine.
_LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1", ""})


def _check_trusted_hosts(report: DoctorReport) -> None:
    """A `*` in AGENTMETRY_TRUSTED_HOSTS turns the Host check off entirely.

    The Host check (`api/trusted_host.py`) is what stops a web page that has
    rebound its own domain to 127.0.0.1 from talking to the API. With `*` it is
    skipped, and nothing here said so: an operator ran with `*` and
    authentication disabled, which let any page that won that race read the
    trail, inject events and close detections, while `doctor` reported only the
    disabled auth. With auth on the token still has to be presented, so it
    warns; with auth off as well it fails.
    """
    from agentmetry.core.auth import auth_is_disabled

    configured = {h.strip() for h in str(settings.trusted_hosts or "").split(",") if h.strip()}
    if "*" not in configured:
        return
    if auth_is_disabled() and not settings.api_key.strip():
        report.fail(
            "trusted_hosts",
            "AGENTMETRY_TRUSTED_HOSTS=* with authentication disabled. The Host check is "
            "off, so a web page that rebinds its domain to 127.0.0.1 can read the trail, "
            "inject events and close detections. Remove the *, and unset "
            "AGENTMETRY_AUTH_DISABLED.",
        )
        return
    report.warn(
        "trusted_hosts",
        "AGENTMETRY_TRUSTED_HOSTS=* turns the Host check off, which is the API's "
        "defence against DNS rebinding. List the host names you need instead.",
    )


def _check_exposure(report: DoctorReport) -> None:
    """Is the API reachable by anyone who cannot already read the trail?

    Authentication is on by default (a per-install token, `core/api_token.py`).
    Turned off with AGENTMETRY_AUTH_DISABLED and combined with a non-loopback
    bind it is an open door: the ingest route accepts forged events into the
    tamper-evident trail, the export route hands over the whole evidence pack,
    and the disposition route lets a stranger close a finding as accepted risk,
    a decision that is then written into the trail as a legitimate human action.

    The enterprise MSI once reached that combination by setting
    AGENTMETRY_HOST=0.0.0.0 without a key, so this check fails rather than
    warns. Disabled on loopback it warns: every local process, and any web page
    that gets a request through, can still read the trail.
    """
    from agentmetry.core import api_token
    from agentmetry.core.auth import auth_is_disabled

    if not settings.fleet_id.strip():
        report.warn(
            "fleet_id",
            "AGENTMETRY_FLEET_ID not set - fleet SIEM queries cannot scope to "
            "this org or business unit",
        )
    else:
        report.ok("fleet_id", f"Fleet id: {settings.fleet_id.strip()}")

    host = os.environ.get("AGENTMETRY_HOST", "127.0.0.1").strip()
    shown = host or "127.0.0.1"
    loopback = host in _LOOPBACK
    has_key = bool(settings.api_key.strip())

    if has_key:
        report.ok("exposure", f"API bound to {shown} - AGENTMETRY_API_KEY required")
        return

    if auth_is_disabled():
        if loopback:
            report.warn(
                "exposure",
                f"API bound to {shown} with authentication DISABLED "
                "(AGENTMETRY_AUTH_DISABLED). Any local process can read the trail "
                "and close detections. Development only.",
            )
            return
        report.fail(
            "exposure",
            f"API bound to {shown} with NO API key and authentication disabled. "
            "Anyone who can reach this host can read the trail, export evidence, "
            "inject events, and close detections. Unset AGENTMETRY_AUTH_DISABLED, "
            "or bind 127.0.0.1.",
        )
        return

    report.ok("exposure", f"API bound to {shown} - per-install token required")
    path = api_token.token_path()
    if not api_token.read_token(path):
        report.ok("api_token", f"Token not created yet; the first start writes {path}")
        return
    private = api_token.is_private(path)
    if private is False:
        report.warn(
            "api_token",
            f"Token at {path} is readable by other users. Restrict it to the owner, "
            "or delete it and restart to have it recreated owner-only.",
        )
    else:
        report.ok("api_token", f"Token at {path}")


def _check_hashing(report: DoctorReport) -> None:
    """Keyed or plain argument fingerprints (pilot hardening item 11).

    Plain SHA-256 of a guessable argument is a lookup away for anyone holding
    the trail or the SIEM index. On one laptop that is the same person; across
    a fleet it is everyone with SIEM read access, so it warns there.
    """
    import os as _os

    keyed = bool(settings.hash_key.strip() or _os.environ.get("AGENTMETRY_HASH_KEY", "").strip())
    if keyed:
        report.ok("hashing", "Tool arguments: HMAC-SHA256 under the fleet key (pseudonymised)")
    elif settings.fleet_id.strip():
        report.warn(
            "hashing",
            "Tool arguments are plain SHA-256 on a fleet install: a guessable argument "
            "can be confirmed by hashing it. Set AGENTMETRY_HASH_KEY (same value on every "
            "host in the fleet) to key them.",
        )
    else:
        report.ok("hashing", "Tool arguments: plain SHA-256 (set AGENTMETRY_HASH_KEY to key them)")


def _check_hooks_installed(report: DoctorReport) -> None:
    """Report coverage per agent surface, from the same registry the beat uses.

    This checked two paths and warned about the one the operator had chosen not
    to install, which trained everyone to ignore the line. It now separates an
    agent that is here and unrecorded (the finding) from one that was never
    installed (nothing to say) and one nothing can check (say so).
    """
    from agentmetry.core.diagnostics import hook_coverage

    report.hook_profile = hook_coverage.attestation_profile()
    if hook_coverage.profile_blind():
        report.hooks = {s.name: hook_coverage.UNKNOWN for s in hook_coverage.SURFACES}
        report.fail(
            "hooks",
            f"Running under a service profile ({Path.home()}). Hook configuration "
            "lives in each developer's profile, so nothing here can see whether "
            "any agent is recorded, and a per-machine install will attest "
            "coverage it does not have.",
        )
        return

    states = hook_coverage.coverage()
    report.hooks = dict(states)
    covered = sorted(n for n, st in states.items() if st == hook_coverage.COVERED)
    uncovered = hook_coverage.uncovered(states)
    unverified = hook_coverage.unverified(states)

    if covered:
        # "Hooks installed", not "Recording": this is a file check. It said
        # Recording on a machine whose orchestrator was down with hundreds of
        # events stuck in the spool. Whether events arrive is the spool and
        # health checks' answer, not this one's.
        report.ok("hooks", f"Hooks installed for: {', '.join(covered)}")
    if uncovered:
        # It used to name scripts/install_<agent>_hooks.ps1, which exist only in a
        # git checkout: a pip install was told to run files it does not have.
        # `hooks install` writes every agent's hooks except Antigravity's.
        fix = "Run `agentmetry hooks install`."
        if "antigravity" in uncovered:
            fix += (
                " Antigravity's hooks come from scripts/install_antigravity_hooks.ps1 "
                "in a clone of the repository."
            )
        report.warn(
            "hooks",
            f"Installed on this machine but NOT recorded: {', '.join(uncovered)}. "
            f"{fix} Codex additionally needs its /hooks trust prompt approved, or it "
            "skips them silently.",
        )
    if unverified:
        report.warn(
            "hooks",
            f"Coverage could not be determined for: {', '.join(unverified)}. "
            "Treat these as unmeasured rather than covered.",
        )
    if not covered and not uncovered and not unverified:
        report.warn(
            "hooks",
            "No supported agent found on this machine, so nothing is being "
            "recorded through hooks.",
        )


def _check_unrecordable(report: DoctorReport) -> None:
    """Name agents that are on this machine and that nothing here can record.

    Mistral Vibe ran a 25-agent repository review on the dogfood machine on
    2026-12-01 and the trail holds no event from it, while this check said
    nothing, because the coverage registry lists only agents with an adapter.
    A gap the recorder knows about and does not mention reads as coverage.

    A warning, and its own code, rather than part of `hooks`: `hooks install`
    cannot fix it, and saying so is the point.
    """
    from agentmetry.core.diagnostics import hook_coverage

    found = hook_coverage.unrecordable()
    report.hooks_unrecordable = [agent.surface.name for agent in found]
    for agent in found:
        report.warn(
            "hooks_unrecordable",
            f"{agent.label} is on this machine ({agent.surface.directory()}), and Agentmetry "
            f"has no adapter for it yet, so none of its tool calls are recorded. "
            f"`agentmetry hooks install` cannot fix this. Support is tracked in {agent.tracking}",
        )


def _last_event_by_source(db_path: Path) -> dict[str, str] | None:
    """The trail index's newest event per source, read-only, or None if unreadable."""
    import sqlite3

    if not db_path.is_file():
        return None
    try:
        con = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True, timeout=5)
        try:
            rows = con.execute(
                "SELECT source_app, MAX(timestamp_utc) FROM audit_events GROUP BY source_app"
            ).fetchall()
        finally:
            con.close()
    except sqlite3.Error:
        return None
    return {source: ts for source, ts in rows if source and ts}


def _check_observed(report: DoctorReport) -> None:
    """Configured is not recorded: which hooked agents have actually sent events.

    `hooks` above is a file check. Codex sat on that green line for a week while
    recording nothing, first because its sandbox could not authenticate (#302)
    and, independently, because Codex skips hooks the developer has not approved
    (#300). This reads the trail index and names every configured agent with no
    event in the observed window. A warning, not a failure: an agent nobody used
    is silent too, and only the person at this machine can tell the two apart.
    """
    from datetime import datetime, timezone

    from agentmetry.core.config import settings
    from agentmetry.core.diagnostics import hook_coverage

    covered = [n for n, s in report.hooks.items() if s == hook_coverage.COVERED]
    if not covered or report.other_install_trail:
        # Another install's recorder writes another index; this one would only
        # report that this install has recorded nothing.
        return
    last_seen = _last_event_by_source(Path(settings.audit_db_path))
    if last_seen is None:
        report.warn(
            "hooks_observed",
            f"No readable trail index at {settings.audit_db_path}, so nothing here can tell "
            "whether the configured hooks are firing.",
        )
        return
    report.hooks_last_seen = {name: last_seen.get(name) for name in covered}
    report.hooks_silent = hook_coverage.silent(report.hooks, last_seen, datetime.now(timezone.utc))
    days = hook_coverage.OBSERVED_WINDOW_DAYS
    if report.hooks_silent:
        report.warn(
            "hooks_observed",
            f"Configured but no event in {days} days: {', '.join(report.hooks_silent)}. "
            "Either the agent was not used, or its hooks are not running. Codex skips "
            "hooks it has not been told to trust (its /hooks prompt). Use the agent once "
            "and run doctor again; until an event arrives, treat it as not recorded.",
        )
    observed = [n for n in covered if n not in report.hooks_silent]
    if observed:
        report.ok("hooks_observed", f"Events observed in the last {days} days from: {', '.join(observed)}")


def _check_codex_sandbox(report: DoctorReport) -> None:
    """Can Codex's sandbox accounts authenticate, where Codex records at all?

    Codex's default Windows sandbox runs hooks as its own local accounts. With
    no ingest-only token they could read, every Codex event was refused and
    lost while `hooks` above still said Codex was installed (#302).
    """
    from agentmetry.core import api_token
    from agentmetry.core.diagnostics import hook_coverage

    if report.hooks.get("codex") != hook_coverage.COVERED:
        return
    accounts = api_token.codex_sandbox_accounts()
    if not accounts:
        return
    path = api_token.ingest_token_path()
    if report.other_install_trail:
        # The sandbox authenticates to the running recorder with that install's
        # token, which this install cannot see. Its own token proves nothing
        # either way.
        report.warn(
            "codex_sandbox",
            "Not checked: the running recorder belongs to another install, whose ingest-only "
            "token Codex's sandbox uses. Run doctor from that install to check it.",
        )
        return
    fix = "Run `agentmetry hooks install` to give them an ingest-only token."
    if not api_token.read_token(path):
        report.fail(
            "codex_sandbox",
            f"Codex runs hooks as its sandbox accounts ({', '.join(accounts)}), and there is "
            f"no ingest-only token they could use, so every Codex event is refused and lost. {fix}",
        )
        return
    readable = api_token.readable_by(path, accounts)
    if readable is None:
        report.warn("codex_sandbox", f"Could not read the ACL on {path} to check Codex's sandbox accounts.")
        return
    missing = [name for name in accounts if name not in readable]
    if missing:
        report.fail(
            "codex_sandbox",
            f"Codex's sandbox accounts {', '.join(missing)} cannot read the ingest-only token, "
            f"so Codex events they send are refused and lost. {fix}",
        )
        return
    report.ok("codex_sandbox", "Codex's sandbox accounts can send events with the ingest-only token")


#: Above this, doctor checks the newest records instead of walking the chain
#: from genesis. A trail of months walked for minutes with nothing printed, and
#: read as a hung command (#366).
TRAIL_FULL_VERIFY_BYTES = 32 * 1024 * 1024
#: How many of the newest records the quick check covers.
TRAIL_TAIL_RECORDS = 5000


def _check_trail(report: DoctorReport, *, full: bool = False) -> None:
    trail = Path(settings.audit_export_path)
    if not trail.is_file():
        report.warn(
            "trail",
            f"No trail yet at {trail.name} - `agentmetry hooks install` records the next "
            "agent session, and `agentmetry demo` shows one without touching this machine",
        )
        return
    from agentmetry.core.audit.trail_chain import verify_trail_file, verify_trail_tail
    from agentmetry.core.audit.trail_rotation import segments

    size = sum(p.stat().st_size for p in segments(trail) if p.is_file())
    if not full and size > TRAIL_FULL_VERIFY_BYTES:
        report.trail_scope = "tail"
        tail = verify_trail_tail(trail, TRAIL_TAIL_RECORDS)
        if not tail.ok:
            report.fail("trail", f"Trail chain BROKEN: {tail.message}")
            return
        report.ok(
            "trail",
            f"Trail chain: {tail.message}. The trail is {size // (1024 * 1024)} MB, so the "
            "whole chain and its anchors were not walked here; `agentmetry doctor --full` or "
            "`agentmetry verify --trail` does that and takes minutes.",
        )
        return

    report.trail_scope = "full"
    result = verify_trail_file(trail)
    if result.ok:
        report.ok("trail", f"Trail chain verified: {result.message}")
    else:
        report.fail("trail", f"Trail chain BROKEN: {result.message}")
        return

    _check_anchors(report, trail)


def _check_anchors(report: DoctorReport, trail: Path) -> None:
    """Report anchor coverage, and stay quiet when there is none.

    Silence is the deliberate part. An unanchored trail is a legitimate
    configuration -- it is what every fresh install has, and the chain still
    does real work -- so a daily WARN saying so would be a nag about a choice
    rather than a report of a problem, and nags are what teach an operator to
    stop reading this output.

    The one case that does warrant a warning is a configured anchor log that is
    not there. That is not a choice, it is an intention that stopped working,
    and the operator believes they are covered when they are not.
    """
    from agentmetry.core.audit.trail_anchor import resolve_anchor_log, verify_anchors

    anchor_log, source = resolve_anchor_log(trail)

    if source == "config" and not anchor_log.is_file():
        report.warn(
            "anchor",
            f"AGENTMETRY_ANCHOR_LOG points at {anchor_log}, which does not exist. "
            "The trail is chain-verified but not anchored.",
        )
        return

    try:
        coverage = verify_anchors(trail, anchor_log, local_only=(source == "default"))
    except Exception as exc:  # a bad anchor log must not sink the whole report
        report.warn("anchor", f"Could not read anchor log {anchor_log}: {exc}")
        return

    if not coverage.checkpoints:
        return

    if not coverage.ok:
        report.fail(
            "anchor",
            "Trail contradicts a published anchor: "
            + "; ".join(f.message for f in coverage.failures),
        )
        return

    detail = f"Trail anchored through record {coverage.anchored_through}"
    if coverage.unanchored:
        detail += f" ({coverage.unanchored} newer chain-verified only)"
    if source == "default":
        detail += "; anchor log sits beside the trail, so copy it off this host"
    report.ok("anchor", detail)


def _check_mcp(report: DoctorReport) -> None:
    """What the agents on this machine are wired to.

    Agentmetry records what an agent did. This records what it was allowed to
    reach, which is the question a security reviewer asks first and the one the
    trail alone cannot answer.

    Never a FAIL. An unpinned MCP server is a risk posture, not a broken install,
    and failing the exit code over somebody else's packaging decision would make
    `doctor` unusable as a health check on the machines that most need it.
    """
    from agentmetry.core.diagnostics.mcp_inventory import collect

    try:
        inv = collect(Path.cwd())
    except Exception as exc:  # a config reader must not sink the report
        report.warn("mcp", f"Could not read MCP configuration: {exc}")
        return

    for path, exc in inv.unreadable:
        report.warn("mcp", f"Unreadable MCP config {Path(path).name}: {exc[:80]}")

    if not inv.servers:
        # Silence rather than an OK line. A machine with no MCP servers is the
        # common case and has nothing to report.
        return

    flagged = inv.flagged
    if flagged:
        report.warn(
            "mcp",
            f"{len(flagged)} of {len(inv.servers)} MCP server(s) resolve code at launch: "
            + "; ".join(f"{s.agent}/{s.name}" for s in flagged[:4])
            + (" ..." if len(flagged) > 4 else "")
            + ". Run `agentmetry mcp` for detail.",
        )
    else:
        report.ok(
            "mcp",
            f"{len(inv.servers)} MCP server(s) configured, all pinned "
            f"(config digest {inv.digest()[:16]})",
        )

    try:
        from agentmetry.core.diagnostics.mcp_schema import load_store

        store = load_store()
    except Exception:
        return
    if store.servers:
        report.ok(
            "mcp_schema",
            f"{len(store.servers)} MCP server schema(s) observed "
            f"(digest {store.digest()[:16]})",
        )


def _check_guard(report: DoctorReport) -> None:
    """Is the agentmetry-guard egress sidecar available and configured?

    Only reports when guard wrapping is on (AGENTMETRY_GUARD=1) or the binary
    is installed: guard is opt-in, so silence means "not used", not "broken".
    A flag set without a binary is a WARN: the operator asked for egress
    visibility and will silently not get it.
    """
    import os
    import shutil
    import subprocess

    from agentmetry.core.paths import data_dir

    enabled = os.environ.get("AGENTMETRY_GUARD", "").strip().lower() in ("1", "true", "yes", "on")
    binary = os.environ.get("AGENTMETRY_GUARD_BIN", "").strip() or shutil.which("agentmetry-guard")
    if not enabled and not binary:
        return
    if not binary:
        report.warn(
            "guard",
            "AGENTMETRY_GUARD=1 but no agentmetry-guard binary found "
            "(set AGENTMETRY_GUARD_BIN or install from "
            "github.com/blitzcrieg1/agentmetry-guard/releases). mcp-proxy falls "
            "back to the raw command, so no egress events will be recorded.",
        )
        return
    try:
        out = subprocess.run(
            [binary, "--version"], capture_output=True, text=True, timeout=5, check=True
        )
        version = (out.stdout or out.stderr).strip() or "unknown"
    except Exception as exc:
        report.warn("guard", f"agentmetry-guard at {binary} did not run: {exc}")
        return
    explicit_config = os.environ.get("AGENTMETRY_GUARD_CONFIG")
    cfg = Path(explicit_config) if explicit_config else data_dir() / "guard.json"
    policy = ""
    if explicit_config or cfg.exists():
        try:
            import json

            doc = json.loads(cfg.read_text(encoding="utf-8"))
            policy = (
                f", {len(doc.get('deny') or [])} deny / {len(doc.get('allow') or [])} allow "
                f"entries in {cfg.name}"
            )
        except (OSError, ValueError, AttributeError, TypeError):
            report.warn("guard", "Guard configuration could not be read as a JSON policy object.")
            return
    wrapping = "wrapping enabled" if enabled else "wrapping disabled"
    report.ok("guard", f"{version} at {binary}{policy} ({wrapping})")


def _check_triage(report: DoctorReport) -> None:
    """Surface the triage backlog without making the operator open the UI.

    A growing pile of undispositioned findings is the failure mode this product
    is most exposed to: detection keeps working, nobody answers it, and the
    evidence pack quietly says so. Warn, never fail - an untriaged detection is
    a task, not a broken install.
    """
    from agentmetry.core.audit.detection.disposition import CLOSED_STATUSES, get_disposition_store

    try:
        counts = get_disposition_store().counts()
    except Exception as exc:  # a missing store must not sink the whole report
        report.warn("triage", f"Could not read triage state: {exc}")
        return

    decided = sum(counts.values())
    if not decided:
        report.warn(
            "triage",
            "No detections have been dispositioned. Detections evidence that "
            "the system noticed, not that anyone acted.",
        )
        return

    open_findings = sum(n for s, n in counts.items() if s not in CLOSED_STATUSES)
    report.ok(
        "triage",
        f"{decided} detection(s) dispositioned; {open_findings} still open",
    )

    # A decision about a rule that no longer exists is still evidence somebody
    # reviewed something, so it is never dropped. It does need saying out loud,
    # or an auditor reads a retired rule as an unreviewed finding.
    try:
        orphans = get_disposition_store().orphaned()
    except Exception:
        return
    if orphans:
        rules = sorted({str(o["rule_id"]) for o in orphans})
        report.warn(
            "triage_orphans",
            f"{len(orphans)} disposition(s) reference rules that no longer exist "
            f"({', '.join(rules[:3])}). Kept as evidence; add a RULE_ALIASES "
            "entry if the rule was renamed rather than retired.",
        )


def _check_autostart(report: DoctorReport) -> None:
    """Say whether anything will restart the recorder without a human.

    `agentmetry install` has existed for a while and nothing ever mentioned it.
    On the machine where this check was written it had never been run, and the
    result was five days of agent activity sitting in the hook spool while the
    trail looked healthy. A capability nobody is told about is worth about as
    much as one that does not exist.

    A warning rather than a failure: running the recorder by hand is a
    legitimate choice, and doctor should not fail an operator for making it.

    A registration that exists but does not work is a different matter, and it
    does fail. Nobody chose that, it looks identical to working from the
    outside, and it is the state this check was in for a day: the task launched
    a module path a package rename had removed, exited 1 every minute, and
    doctor called it OK because something was registered.
    """
    from agentmetry.core.diagnostics import autostart

    state = autostart.status()
    if state.configured and state.healthy is False:
        report.fail("autostart", f"Autostart is broken ({state.backend}): {state.detail}")
        return
    if state.configured:
        report.ok("autostart", f"Starts automatically ({state.backend}): {state.detail}")
        return
    report.warn(
        "autostart",
        f"Nothing restarts the recorder ({state.backend}: {state.detail}). "
        "Hooks keep capturing to the spool while it is down, and spooled events "
        "expire after 7 days. Run `agentmetry install` to fix.",
    )


# A backlog this deep, or this old, is no longer "the orchestrator restarted a
# moment ago". It means capture is not reaching the trail, and for a flight
# recorder that is a failure, not a note.
_SPOOL_FAIL_DEPTH = 100
_SPOOL_FAIL_AGE_SECONDS = 24 * 3600


def _check_spool(report: DoctorReport) -> None:
    """Surface events the hooks captured but the trail has not accepted.

    A small spool is normal for a moment after a restart and drains on a timer.
    A large or old one means the orchestrator is not reachable from the hooks,
    and the operator would otherwise see a healthy-looking trail that is quietly
    missing sessions. Events past MAX_AGE_SECONDS stop being replayable, so the
    age is a countdown, not a statistic.
    """
    from agentmetry.core.audit.spool import (
        MAX_AGE_SECONDS,
        expired_path,
        rejected_path,
        spool_depth,
        spool_oldest_age_seconds,
    )

    depth = spool_depth()
    quarantined = expired_path()
    # Rows the drain refused for a missing or bad signature. A hook running an
    # older runtime than the recorder writes these, and so does anyone forging
    # events, so the operator has to look rather than be told which.
    rejected = rejected_path()
    rejected_note = (
        f". Rows without a valid signature were set aside unreplayed: {rejected}"
        " (hooks on an older runtime than the recorder write these)"
        if rejected.is_file()
        else ""
    )

    if depth == 0:
        if quarantined.is_file():
            report.warn(
                "spool",
                f"Spool empty, but past events were quarantined unreplayed: {quarantined}"
                + rejected_note,
            )
        elif rejected_note:
            report.warn("spool", "Spool empty" + rejected_note)
        else:
            # An empty spool means nothing is waiting, not that capture works:
            # a machine with no hooks and no recorder has an empty spool too.
            report.ok("spool", "No pending hook spool")
        return

    age = spool_oldest_age_seconds() or 0.0
    hours = age / 3600
    message = f"{depth} event(s) pending replay; oldest {hours:.1f}h old"

    if depth >= _SPOOL_FAIL_DEPTH or age >= _SPOOL_FAIL_AGE_SECONDS:
        remaining = (MAX_AGE_SECONDS - age) / 3600
        if remaining <= 0:
            message += ". The oldest are past the replay window already"
        else:
            message += f". The oldest become unreplayable in {remaining:.0f}h"
        message += ". Is the orchestrator running and reachable at the hook's base URL?"
        report.fail("spool", message + rejected_note)
        return

    report.warn("spool", message + rejected_note)


_UNRECOGNISED_HOOK_WINDOW_SECONDS = 7 * 24 * 3600


def _check_unrecognised_hooks(
    report: DoctorReport,
    *,
    window_seconds: int = _UNRECOGNISED_HOOK_WINDOW_SECONDS,
) -> None:
    """Warn when hooks recently dropped an unrecognised event name (#392)."""
    from datetime import datetime, timezone

    from agentmetry.core import paths

    log_path = paths.unrecognised_hooks_path()
    if not log_path.is_file():
        report.ok("unrecognised_hooks", "No recent unrecognised hook names")
        return

    now = datetime.now(timezone.utc)
    grouped: dict[tuple[str, str], dict[str, object]] = {}
    total = 0
    try:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        report.warn("unrecognised_hooks", f"Could not read unrecognised hook log ({log_path}): {exc}")
        return

    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        ts_raw = str(item.get("timestamp_utc") or "").strip()
        if not ts_raw:
            continue
        try:
            ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
        except ValueError:
            continue
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        age = (now - ts).total_seconds()
        if age > window_seconds:
            continue

        src = str(item.get("source_app") or "unknown").strip() or "unknown"
        name = str(item.get("hook_name") or "<empty>").strip() or "<empty>"
        key = (src, name)
        total += 1
        entry = grouped.get(key)
        if entry is None:
            grouped[key] = {"source_app": src, "hook_name": name, "count": 1, "last_seen": ts_raw}
        else:
            entry["count"] = int(entry["count"]) + 1
            if ts_raw > str(entry["last_seen"]):
                entry["last_seen"] = ts_raw

    if not grouped:
        report.ok("unrecognised_hooks", "No recent unrecognised hook names")
        return

    ordered = sorted(
        grouped.values(),
        key=lambda e: (-int(e["count"]), str(e["source_app"]), str(e["hook_name"])),
    )
    report.hooks_unrecognised = ordered
    summary_parts = [f"{e['source_app']}:{e['hook_name']} ({e['count']}x)" for e in ordered[:10]]
    extra = f" (+{len(ordered) - 10} more)" if len(ordered) > 10 else ""
    days = max(1, round(window_seconds / 86400))
    report.warn(
        "unrecognised_hooks",
        f"{total} unrecognised hook event(s) dropped in the last {days}d: "
        + ", ".join(summary_parts)
        + extra
        + f". Check hook config casing/names ({log_path})",
    )


def _check_manifests(report: DoctorReport) -> None:
    dlp_path = Path(settings.dlp_rules_path)
    if not dlp_path.is_file():
        report.fail("dlp", f"DLP manifest missing at {dlp_path}")
    else:
        try:
            from agentmetry.core.audit.dlp.loader import load_dlp_rules

            rules = load_dlp_rules(dlp_path)
            report.ok("dlp", f"{len(rules)} DLP rules load from {dlp_path.name}")
        except Exception as exc:
            report.fail("dlp", f"DLP manifest failed to load: {exc}")

    tp_path = Path(settings.tool_policy_path)
    if not tp_path.is_file():
        report.fail("tool_policy", f"Tool policy manifest missing at {tp_path}")
    else:
        try:
            from agentmetry.core.audit.tool_policy.loader import load_tool_policy

            rules, default = load_tool_policy(tp_path)
            report.ok(
                "tool_policy",
                f"{len(rules)} tool policy rules load (default: {default})",
            )
        except Exception as exc:
            report.fail("tool_policy", f"Tool policy manifest failed to load: {exc}")

    det_path = Path(settings.detection_rules_path)
    if not det_path.is_file():
        report.fail("detection", f"Detection manifest missing at {det_path}")
    else:
        try:
            from agentmetry.core.audit.detection.yaml_config import load_manifest

            manifest = load_manifest(reload=True)
            thresholds = manifest.get("thresholds") or {}
            count_rules = manifest.get("count_rules") or []
            report.ok(
                "detection",
                f"{len(count_rules)} YAML count rules + {len(thresholds)} thresholds from {det_path.name}",
            )
        except Exception as exc:
            report.fail("detection", f"Detection manifest failed to load: {exc}")

    # install.ps1 exists only in a checkout. A wheel or uvx install was told to
    # run a script it does not have, the same class of hint 0.9.4 removed.
    from agentmetry.core.audit.hook_bootstrap import hook_target

    hint = "AGENTMETRY_TOOL_POLICY_MODE=block and AGENTMETRY_DLP_MODE=block in .env"
    if hook_target() == "repo":
        hint += ", or scripts/install.ps1 -ToolPolicyBlock"
    report.ok(
        "hook_enforcement",
        f"Tool policy={settings.tool_policy_mode}, DLP={settings.dlp_mode} (to enforce: {hint})",
    )


def _check_optional_vault(
    report: DoctorReport, vault: Path, *, fix_drivers: bool
) -> None:
    """Demo MCP vault checks - optional runtime, never a doctor failure.

    The SIEM records IDE hook traffic with no vault at all. These checks only
    run when a vault directory exists, and the worst they produce is a warn.
    """
    if not vault.is_dir():
        report.ok("vault", "Demo MCP vault not present (optional) - skipped")
        return

    report.ok("vault", f"Demo vault found at {vault} (optional runtime)")
    drivers_path = vault / ".system" / "drivers.json"
    example_path = vault / ".system" / "drivers.json.example"

    if not drivers_path.is_file():
        if fix_drivers and example_path.is_file():
            shutil.copy(example_path, drivers_path)
            report.ok("drivers", f"Created {drivers_path.name} from drivers.json.example")
        else:
            report.warn(
                "drivers",
                f"No {drivers_path.name} - demo MCP drivers disabled "
                "(copy drivers.json.example or run `agentmetry doctor --fix`)",
            )
            return

    try:
        raw = json.loads(drivers_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        report.warn("drivers", f"drivers.json invalid JSON: {exc}")
        return

    drivers = raw.get("drivers") or []
    report.ok("drivers", f"{len(drivers)} driver entries in drivers.json")

    absolute_entries = [d.get("name", "?") for d in drivers if entry_has_absolute_paths(d)]
    if absolute_entries:
        if fix_drivers:
            if normalize_drivers_file(drivers_path, vault_path=vault):
                report.ok(
                    "drivers_portable",
                    "Rewrote drivers.json with {PYTHON}/{ORCHESTRATOR_ROOT}/{VAULT_PATH} tokens",
                )
                raw = json.loads(drivers_path.read_text(encoding="utf-8"))
                drivers = raw.get("drivers") or []
                absolute_entries = [
                    d.get("name", "?") for d in drivers if entry_has_absolute_paths(d)
                ]
            else:
                report.warn("drivers_portable", "Nothing to rewrite in drivers.json")
        if absolute_entries:
            report.warn(
                "drivers_absolute",
                f"Machine-specific paths in: {', '.join(absolute_entries)} "
                "(run `agentmetry doctor --fix`)",
            )
    else:
        report.ok("drivers_portable", "drivers.json uses portable path tokens")

    invalid: list[str] = []
    for entry in drivers:
        try:
            DriverSpec.model_validate(resolve_driver_entry(entry, vault_path=vault))
        except Exception:
            invalid.append(str(entry.get("name", "?")))
    if invalid:
        report.warn("drivers_schema", f"Invalid driver entries: {', '.join(invalid)}")
    else:
        report.ok("drivers_schema", "All driver entries validate")


def _check_extensions(report: DoctorReport) -> None:
    """Report enterprise extension packages (entry points) if installed."""
    from agentmetry.core.extensions import _iter_extension_entry_points, get_extension_registry

    registry = get_extension_registry()
    if registry.loaded:
        names = ", ".join(item.name for item in registry.loaded)
        report.ok("extensions", f"Enterprise extensions loaded: {names}")
        return

    eps = list(_iter_extension_entry_points())
    if not eps:
        report.ok("extensions", "Open-source core (no enterprise extensions installed)")
        return

    names = ", ".join(sorted(ep.name for ep in eps))
    report.ok(
        "extensions",
        f"Enterprise extension packages installed ({names}) - loaded on orchestrator start",
    )


def _check_ask_gate(report: DoctorReport) -> None:
    """Where a policy `ask` really reaches a human, and where it becomes deny.

    An ask the agent ignores is an allow, so every agent and hook not known to
    honour one enforces it as deny. That is the right failure direction, but an
    operator who wrote an ask rule should learn it here, not from a tool that was
    blocked when they expected a prompt.
    """
    try:
        from agentmetry.core.audit.tool_policy.capability import ASK_HONOURED
        from agentmetry.core.audit.tool_policy.loader import load_tool_policy

        rules, _default = load_tool_policy(Path(settings.tool_policy_path))
    except Exception as exc:
        report.warn("ask_gate", f"Could not read ask rules: {exc}")
        return

    asks = [r.id for r in rules if r.action == "ask"]
    if not asks:
        report.ok("ask_gate", "No ask rules in the tool policy")
        return

    prompts = ", ".join(f"{agent} {hook}" for agent, hook in sorted(ASK_HONOURED))
    report.ok(
        "ask_gate",
        f"{len(asks)} ask rule(s). A real prompt on: {prompts}. "
        "Everywhere else an ask is enforced as deny, never allowed",
    )
    if settings.tool_policy_mode != "block":
        report.warn(
            "ask_gate",
            f"Tool policy mode is {settings.tool_policy_mode}, so ask rules are recorded "
            "and never prompt. Set AGENTMETRY_TOOL_POLICY_MODE=block to enforce them",
        )


def _check_managed_policy(report: DoctorReport) -> None:
    """Which keys a fleet locked, and every managed source that was refused.

    A refused file fails rather than warns: an admin put it there to lock
    something, and on this machine nothing it says is in force. The fix for a
    file the developer could have edited is to take that ability away, never
    to honour it, so the message says how.
    """
    from agentmetry.core import managed_policy

    try:
        policy = managed_policy.load_policy()
    except Exception as exc:
        report.fail("managed_policy", f"Managed policy could not be read: {exc}")
        return
    report.policy_locked = sorted(policy.locked)
    report.policy_pinned = list(policy.pinned)
    report.policy_rejected = [s.location for s in policy.rejected]
    for source in policy.rejected:
        hint = "" if source.location == managed_policy.REGISTRY_LOCATION else (
            " " + managed_policy.remediation(source.location)
        )
        report.fail("managed_policy", f"Managed policy {source.location} {source.reason}.{hint}")
    for source in policy.sources:
        if source.accepted and source.unknown:
            report.warn(
                "managed_policy",
                f"{source.location} sets keys this release does not know, ignored: "
                f"{', '.join(source.unknown)}",
            )
    if not policy.locked:
        if not policy.rejected:
            report.ok("managed_policy", "No managed policy; the environment and .env apply")
        return
    where = ", ".join(s.location for s in policy.sources if s.accepted)
    report.ok("managed_policy", f"Managed policy locks {', '.join(sorted(policy.locked))} ({where})")
    for key in policy.pinned:
        report.ok(
            "managed_policy",
            f"{key} pinned to the built-in manifest because {managed_policy.PINNED_BY[key]} "
            f"is locked; lock {key} too to use another",
        )
    for key in managed_policy.PINNED_BY:
        if key not in policy.locked:
            continue
        try:
            managed_policy.read_trusted(Path(str(policy.locked[key])))
        except (managed_policy.Untrusted, OSError) as exc:
            report.warn(
                "managed_policy",
                f"Locked {key} is a file the developer may be able to edit: {exc}",
            )


def run_doctor(
    *,
    vault_path: Path | None = None,
    fix_drivers: bool = False,
    full_trail: bool = False,
    recorder_url: str = "",
) -> DoctorReport:
    """SIEM preflight. The recorder is the product; the demo vault is optional.

    Order and severity reflect that: a missing DLP manifest or a broken trail
    chain is a failure, a missing vault is not - the previous doctor hard-failed
    on vault/drivers.json and returned early, so a recorder-only install (the
    documented quick start) showed FAIL while capturing perfectly. Vault checks
    now run last and can only warn.
    """
    report = DoctorReport()
    orch = orchestrator_root()

    # --- SIEM flight recorder ------------------------------------------------
    # A source checkout has a pyproject next to the package; an installed one
    # does not, and never will. Failing on its absence told every pip user their
    # working install was broken as the first line of the first command they
    # run, which is a poor way to meet someone.
    if (orch / "pyproject.toml").is_file():
        report.ok("orchestrator", f"Orchestrator root {orch}")
    elif (Path(__file__).resolve().parents[2] / "__init__.py").is_file():
        report.ok("orchestrator", f"Installed package at {Path(__file__).resolve().parents[2]}")
    else:
        report.fail("orchestrator", f"Expected orchestrator at {orch}")

    py = Path(default_python())
    if py.is_file():
        report.ok("python", f"Python interpreter {py}")
    else:
        report.warn("python", f"Python not found at {py} - run pip install -e '.[dev]'")

    from agentmetry.core import paths

    env_file = paths.env_file()
    if env_file.is_file():
        report.ok("env", f"Found {env_file} (secrets stay gitignored)")
    else:
        example = paths.PACKAGE_PARENT / ".env.example"
        if paths.is_checkout() and example.is_file():
            report.warn("env", f"No {env_file} - copy {example} to change a default")
        else:
            # An installed package ships no .env.example and needs no .env: every
            # setting has a default. Telling a pip user to copy a file they do not
            # have was the first thing a fresh install got wrong.
            report.ok(
                "env",
                f"No .env, so defaults are in use. Any AGENTMETRY_* setting can go in {env_file}",
            )

    data_dir = paths.data_dir()
    legacy = paths.legacy_site_packages_data()
    if legacy is not None:
        # Not moved automatically: a hash-chained trail is evidence, and
        # relocating evidence silently is not the recorder's call.
        report.warn(
            "data_location",
            f"A trail written by an earlier release is still at {legacy}, inside site-packages, "
            f"where pip uninstall or a venv rebuild deletes it. Move it to {data_dir} "
            "with the orchestrator stopped.",
        )
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        probe = data_dir / ".doctor-probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        report.ok("data", f"Data directory writable: {data_dir}")
    except OSError as exc:
        report.fail("data", f"Data directory not writable ({data_dir}): {exc}")

    _check_managed_policy(report)
    _check_manifests(report)
    _check_ask_gate(report)
    _check_exposure(report)
    _check_trusted_hosts(report)
    _check_hashing(report)
    _check_trail(report, full=full_trail)
    _check_triage(report)
    _check_spool(report)
    _check_autostart(report)
    _check_health_endpoint(report, recorder_url)
    _check_forwarding(report, recorder_url)
    _check_hooks_installed(report)
    _check_unrecordable(report)
    _check_observed(report)
    _check_unrecognised_hooks(report)
    _check_codex_sandbox(report)
    _check_mcp(report)
    _check_guard(report)
    _check_extensions(report)

    # --- Optional governed runtime (demo vault) ------------------------------
    vault = Path(vault_path or settings.vault_path).resolve()
    _check_optional_vault(report, vault, fix_drivers=fix_drivers)

    return report


def format_report(report: DoctorReport) -> str:
    lines: list[str] = []
    for finding in report.findings:
        prefix = {"ok": "OK", "warn": "WARN", "fail": "FAIL"}[finding.severity]
        lines.append(f"  [{prefix}] {finding.message}")
    return "\n".join(lines)


#: Bumped when a field changes meaning or goes away. Adding one does not bump it.
JSON_SCHEMA = 1


def report_payload(report: DoctorReport) -> dict:
    """`doctor --json`: the report as fields a deployment script can test.

    `hooks` uses the coverage vocabulary (`covered`, `uncovered`, `absent`,
    `unknown`), and `absent` is an agent that is not installed, not drift.
    `orchestrator_reachable` is true only when the health route answered 200.
    `exit_code` is the one the command returns.
    """
    from agentmetry.core.version import __version__

    return {
        "schema": JSON_SCHEMA,
        "version": __version__,
        "exit_code": report.exit_code,
        "orchestrator_reachable": report.orchestrator_reachable,
        "hook_profile": report.hook_profile,
        "hooks": dict(report.hooks),
        "hooks_last_seen": dict(report.hooks_last_seen),
        "hooks_silent": list(report.hooks_silent),
        "hooks_unrecordable": list(report.hooks_unrecordable),
        "hooks_unrecognised": list(report.hooks_unrecognised),
        "other_install_trail": report.other_install_trail,
        "trail_scope": report.trail_scope,
        "policy": {
            "locked": list(report.policy_locked),
            "pinned": list(report.policy_pinned),
            "rejected": list(report.policy_rejected),
        },
        "findings": [
            {"severity": f.severity, "code": f.code, "message": f.message}
            for f in report.findings
        ],
    }


def print_report(report: DoctorReport, *, as_json: bool = False) -> None:
    if as_json:
        print(json.dumps(report_payload(report), indent=2))
    else:
        print("Agentmetry doctor\n" + format_report(report))


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="agentmetry-doctor")
    parser.add_argument("--fix", action="store_true", help="rewrite drivers.json to portable tokens")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--full", action="store_true", help="walk the whole trail chain, however long")
    args = parser.parse_args(argv)
    report = run_doctor(fix_drivers=args.fix, full_trail=args.full)
    print_report(report, as_json=args.json)
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
