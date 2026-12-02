"""Which agent surfaces on this machine are actually recorded.

The heartbeat and `doctor` both hardcoded two paths, Cursor and Claude, while
`hook_bootstrap` shipped installers for six surfaces and the ingest script
mapped nine. So the recorder attested full coverage on a machine where Codex,
Qwen, Kimi, Qoder or CodeBuddy were running unrecorded. That is the same lie the
heartbeat exists to prevent, arriving from inside the recorder, which is why the
registry now lives in one place that both callers read.

## Four states, because "false" was answering two different questions

`hooks[name] = False` used to mean both "the hook was removed" and "this agent
was never on this machine". Those deserve opposite responses: the first is an
incident, the second is Tuesday. A developer who has never installed Claude Code
was permanently degrading their own heartbeat, and a fleet that learns to ignore
a degraded beat has no tamper signal left.

    covered    the agent is installed here and our hook is in its config
    uncovered  the agent is installed here and our hook is NOT  <- the incident
    absent     the agent is not on this machine
    unknown    we cannot check, and will not pretend otherwise

`unknown` is not a soft `covered`. It is reserved for the case where the answer
is not merely negative but unobtainable, which today means the service profile
below.

Getting the surfaces right took two passes, and the first pass is worth naming.
Codex and Antigravity were initially recorded as uncheckable on the grounds that
neither has a PowerShell installer. That was a conclusion drawn from searching
`hook_bootstrap` and `scripts/` alone. Both are in fact documented and checkable:
`adapters/codex/hooks.agentmetry.json` merges into `~/.codex/hooks.json`, and
`install_antigravity_hooks.ps1` writes `~/.gemini/config/hooks.json`. Missing
installer is not the same fact as missing support, and reporting `unknown` for a
surface that can be checked hides a real `uncovered`, which is the finding.

One caveat a file check genuinely cannot cover: Codex uses a hash-based trust
prompt and skips untrusted hooks silently. A `covered` Codex is configured, not
proven to be firing.

## The service-profile trap

Every path here hangs off `Path.home()`. Under the MSI the orchestrator runs as
LocalSystem, where that resolves to the SYSTEM profile: hooks get written there,
found there, and reported as installed, while no developer's IDE ever reads that
directory. A per-machine install would then attest full coverage for a fleet
recording nothing. So a service profile is a definite failure rather than an
unknown, and it degrades the beat.

`AGENTMETRY_USER_PROFILE_DIR` (or `--user-profile-dir`) is the way out: a
service told whose home to read reads that developer's configs, and is not
blind. `profile_blind()` is the one test for "nothing here can be seen".
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from agentmetry.core.paths import named_user_profile, user_profile_dir

#: What our hook command looks like in a config we merged into. Checking for the
#: marker rather than for the file means an IDE config the user owns is judged on
#: our half of it. `agentaudit_ingest` is the pre-rename name, still on disk for
#: anyone who installed before 0.4.0.
#:
#: Matched case-sensitively and in lower case on purpose: `AGENTMETRY_API_KEY` in
#: an `env` block is not a hook, and an installed-looking config that captures
#: nothing is the exact failure this module exists to catch.
def _default_markers() -> tuple[str, ...]:
    """Read the executable tokens from hook_bootstrap rather than restating them.

    Two lists of "what our hook command looks like" is the same drift that let
    this module check two agents while six installers existed. The installer
    writes the command; the installer's module owns the vocabulary.
    """
    try:
        from agentmetry.core.audit.hook_bootstrap import HOOK_COMMAND_TOKENS

        return HOOK_COMMAND_TOKENS
    except Exception:
        # Coverage reporting must survive an import problem in the installer.
        return ("agentmetry_ingest", "agentaudit_ingest")


_DEFAULT_MARKERS = _default_markers()

COVERED = "covered"
UNCOVERED = "uncovered"
ABSENT = "absent"
UNKNOWN = "unknown"


@dataclass(frozen=True)
class Surface:
    """One agent host, and how to tell whether we record it."""

    name: str
    #: Directory whose existence means the agent has run on this machine.
    home_env: str
    home_rel: str
    #: Config files we merge our hook into, relative to that directory. More than
    #: one because Antigravity loads from whichever of its locations applies, and
    #: a machine hooked in only the scratch profile is still recorded.
    configs: tuple[str, ...]
    #: Overridden where our command is not the ingest script itself.
    markers: tuple[str, ...] = _DEFAULT_MARKERS
    #: Paths under that directory that only this agent creates. Empty means the
    #: directory is the agent's own and its existence is the answer. Set where
    #: the directory is shared with another program, so that program's presence
    #: does not read as this agent's.
    presence: tuple[str, ...] = ()

    def directory(self) -> Path:
        override = os.environ.get(self.home_env, "").strip() if self.home_env else ""
        if override:
            return Path(override).expanduser()
        return user_profile_dir() / self.home_rel

    def installed(self) -> bool:
        """Whether this agent is on the machine, as far as the disk can say.

        A config we write counts as presence too: if our hook is in one of its
        files, somebody installed it for this agent, and reporting the agent
        absent would hide a hook that is there.
        """
        root = self.directory()
        if not root.is_dir():
            return False
        if not self.presence:
            return True
        return any((root / rel).exists() for rel in (*self.presence, *self.configs))


#: Mirrors hook_bootstrap's installers, plus the two surfaces that have none.
#: Adding an installer without adding a row here is the drift this module exists
#: to stop, and test_hook_coverage.py fails when the two disagree.
SURFACES: tuple[Surface, ...] = (
    Surface("cursor", "", ".cursor", ("hooks.json",)),
    Surface("claude", "", ".claude", ("settings.json",)),
    Surface("qwen", "QWEN_HOME", ".qwen", ("settings.json",)),
    Surface("qoder", "", ".qoder", ("settings.json",)),
    Surface("codebuddy", "", ".codebuddy", ("settings.json",)),
    Surface("kimi", "KIMI_CODE_HOME", ".kimi-code", ("config.toml",)),
    # Codex has no PowerShell installer, which is not the same as having no
    # supported path: `adapters/codex/hooks.agentmetry.json` merges into
    # ~/.codex/hooks.json and docs/agentmetry-external-ingest.md documents it.
    # Coverage here is a file check like any other. What it cannot see is
    # Codex's hash-based trust prompt, which skips untrusted hooks silently, so
    # a covered Codex is configured rather than proven to be firing.
    Surface("codex", "", ".codex", ("hooks.json",)),
    # Copilot CLI and VS Code agent mode both read ~/.copilot/hooks/*.json, and
    # the installer writes its own file there. The directory is Copilot CLI's,
    # so a machine with only VS Code Copilot may report absent: VS Code does not
    # necessarily create it. What a file check cannot see is VS Code's
    # `chat.useHooks` switch or an organisation policy that turns hooks off,
    # which `agentmetry posture` reports.
    Surface("copilot", "COPILOT_HOME", ".copilot", ("hooks/agentmetry.json",)),
    # Antigravity 2.0 usually runs from ~/.gemini/antigravity/scratch rather
    # than the repo, so scripts/install_antigravity_hooks.ps1 writes both. Either
    # one means the agent is recorded. Its command is a .cmd wrapper, not the
    # ingest script, hence the marker override.
    #
    # ~/.gemini is not Antigravity's alone: Gemini CLI keeps its settings.json
    # there too. Treating the directory as the answer reported every machine
    # with only Gemini CLI as an uncovered Antigravity, which degraded its beat
    # for an agent that was never installed. Antigravity's own data lives in
    # ~/.gemini/antigravity, so that, or one of our hook files, is presence.
    Surface(
        "antigravity",
        "",
        ".gemini",
        ("config/hooks.json", "antigravity/scratch/.agents/hooks.json"),
        markers=("agentmetry_antigravity_hook", *_DEFAULT_MARKERS),
        presence=("antigravity",),
    ),
)


@dataclass(frozen=True)
class Unrecordable:
    """An agent that runs on developer machines and that no adapter here records."""

    surface: Surface
    #: The name a developer knows it by, for the doctor line.
    label: str
    #: Where support is tracked, so the warning has somewhere to go.
    tracking: str


#: Agents doctor reports as present and unrecordable. Deliberately not in
#: SURFACES. An `uncovered` surface degrades the heartbeat and makes `hooks
#: status` exit 1, which tells a fleet that installing will help. For these,
#: installing cannot help: there is no hook to install. Putting one there would
#: degrade the beat of every machine that has it, with no remedy, and loop any
#: remediation script that reruns the install on exit 1. A beat a fleet learns
#: to ignore is no tamper signal at all. So the gap is said once, by doctor, and
#: the attestation stays about hooks that can exist.
#:
#: When an adapter ships, the agent moves to SURFACES and leaves this list.
UNRECORDABLE: tuple[Unrecordable, ...] = (
    # Mistral Vibe keeps its state in ~/.vibe, or wherever VIBE_HOME points
    # (vibe/utils/vibe_home.py). The name is generic enough that the directory
    # alone is not the answer: config.toml and vibehistory are what Vibe writes.
    Unrecordable(
        Surface("vibe", "VIBE_HOME", ".vibe", (), presence=("config.toml", "vibehistory")),
        "Mistral Vibe",
        "https://github.com/blitzcrieg1/agentmetry/issues/555",
    ),
)


def is_service_profile(home: Path | None = None) -> bool:
    """True when `Path.home()` is a service account's profile, not a person's.

    Windows LocalSystem lands in System32/config/systemprofile; LocalService and
    NetworkService land under Windows/ServiceProfiles. Matching on the path
    rather than on the account name means this also catches a service running
    under a profile nobody anticipated.
    """
    text = str(home if home is not None else Path.home()).replace("\\", "/").lower()
    return "/config/systemprofile" in text or "/windows/serviceprofiles/" in text


def profile_blind() -> bool:
    """True when no developer's configs are in view: a service profile with no
    `AGENTMETRY_USER_PROFILE_DIR` naming whose home to read."""
    return is_service_profile() and not named_user_profile()


def attestation_profile() -> str:
    """What a heartbeat says about whose configs it attests: `service` when
    blind, else `user`, including a service that was named a developer."""
    return "service" if profile_blind() else "user"


def _has_marker(path: Path, markers: tuple[str, ...]) -> bool:
    try:
        if not path.is_file():
            return False
        body = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return any(marker in body for marker in markers)


def coverage() -> dict[str, str]:
    """Per-surface state, re-read from disk on every call.

    Deliberately not cached. A hook removed at 11am must show in the 11:05 beat;
    a value captured at boot keeps asserting the configuration the machine had
    when it last restarted, which is precisely the lie being hunted.
    """
    if profile_blind():
        # Every path below would describe the service's own profile. Reporting
        # confident per-agent answers from it is worse than reporting none.
        return {s.name: UNKNOWN for s in SURFACES}

    result: dict[str, str] = {}
    for surface in SURFACES:
        try:
            present = surface.installed()
        except OSError:
            present = False
        if not present:
            result[surface.name] = ABSENT
            continue
        hooked = any(
            _has_marker(surface.directory() / rel, surface.markers)
            for rel in surface.configs
        )
        result[surface.name] = COVERED if hooked else UNCOVERED
    return result


def hook_flags(states: dict[str, str] | None = None) -> dict[str, bool]:
    """The legacy `heartbeat.hooks` shape: name -> "our hook is in that file".

    Kept because `heartbeat.hooks.cursor` is written into published Splunk and
    Sigma rules, the enterprise TA, and whatever customers wrote themselves. The
    keys never disappear and never change meaning; the surfaces they never
    covered are added alongside. What changed is that nothing decides `degraded`
    from this dict any more, because a bool cannot separate a removed hook from
    an agent that was never installed.
    """
    states = states if states is not None else coverage()
    return {name: state == COVERED for name, state in states.items()}


def uncovered(states: dict[str, str] | None = None) -> list[str]:
    """Agents running on this machine whose calls are not being recorded."""
    states = states if states is not None else coverage()
    return sorted(n for n, s in states.items() if s == UNCOVERED)


def unrecordable() -> list[Unrecordable]:
    """Agents on this machine that nothing here can record, re-read from disk.

    Empty under a blind service profile: that profile shows no developer's home,
    so it cannot say what a developer runs, and `coverage()` already reports the
    blindness itself.
    """
    if profile_blind():
        return []
    found = []
    for agent in UNRECORDABLE:
        try:
            if agent.surface.installed():
                found.append(agent)
        except OSError:
            continue
    return found


def unverified(states: dict[str, str] | None = None) -> list[str]:
    """Agents whose state could not be determined at all.

    Neither coverage nor an incident, and today only produced by the service
    profile. Kept as a distinct field because "we could not look" and "we looked
    and found nothing" are different claims, and collapsing them is how a fleet
    dashboard turns green over a blind spot.
    """
    states = states if states is not None else coverage()
    return sorted(n for n, s in states.items() if s == UNKNOWN)


#: How long a configured agent may go without an event before coverage stops
#: taking the configuration's word for it.
OBSERVED_WINDOW_DAYS = 7


def silent(
    states: dict[str, str],
    last_seen: dict[str, str],
    now: datetime,
    days: int = OBSERVED_WINDOW_DAYS,
) -> list[str]:
    """Agents whose hooks are configured but whose events have not arrived.

    `covered` is a file check: the hook entry exists. It does not say the agent
    ran the hook. Codex skips a configured hook until the developer approves
    it, and its Windows sandbox once could not authenticate (#300, #302); both
    looked covered for a week while nothing was recorded. An agent nobody used
    is silent too, which is why this is its own list and not a failure: the
    honest claim is "configured, not observed", never "recorded".

    `last_seen` maps a source app to its newest event timestamp; a surface is
    matched to the source app of the same name.
    """
    cutoff = now - timedelta(days=days)
    out = []
    for name, state in states.items():
        if state != COVERED:
            continue
        raw = last_seen.get(name)
        try:
            seen = datetime.fromisoformat(raw.replace("Z", "+00:00")) if raw else None
        except ValueError:
            seen = None
        if seen is not None and seen.tzinfo is None:
            seen = seen.replace(tzinfo=timezone.utc)
        if seen is None or seen < cutoff:
            out.append(name)
    return sorted(out)


def summary_lines(states: dict[str, str] | None = None) -> list[str]:
    states = states if states is not None else coverage()
    if profile_blind():
        return [
            "  hooks: UNKNOWN, running under a service profile "
            f"({Path.home()}); no developer's configuration is visible from here"
        ]
    lines = []
    for label, names in (
        ("recorded", sorted(n for n, s in states.items() if s == COVERED)),
        ("NOT recorded", uncovered(states)),
        ("unverifiable", unverified(states)),
        ("not installed", sorted(n for n, s in states.items() if s == ABSENT)),
    ):
        if names:
            lines.append(f"  {label}: {', '.join(names)}")
    return lines
