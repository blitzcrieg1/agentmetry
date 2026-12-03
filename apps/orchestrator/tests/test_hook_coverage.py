"""Coverage attestation across every agent surface, not just the two we bootstrap.

The heartbeat existed to make a removed hook loud, and it checked Cursor and
Claude while the ingest script mapped nine agents and six had installers. On a
machine running Codex that beat said `success`, which is the failure this whole
feature was built to prevent, produced by the feature itself.

Two classes of test here. One pins the semantics: absent is not uncovered, and
unknown is not covered. The other pins the registry against `hook_bootstrap`, so
adding an installer without adding a surface fails here rather than silently
shipping another blind spot.
"""

from __future__ import annotations

import json

import pytest

from agentmetry.core.audit import heartbeat
from agentmetry.core.diagnostics import hook_coverage


@pytest.fixture()
def home(tmp_path, monkeypatch):
    """An empty home: every agent absent until the test installs one."""
    monkeypatch.setattr(hook_coverage.Path, "home", staticmethod(lambda: tmp_path))
    for var in ("QWEN_HOME", "KIMI_CODE_HOME", "VIBE_HOME"):
        monkeypatch.delenv(var, raising=False)
    return tmp_path


def _install(home, rel, config, *, hooked=True):
    d = home / rel
    d.mkdir(parents=True, exist_ok=True)
    if config:
        body = {"hooks": {"cmd": "python agentmetry_ingest.py cursor hook"}} if hooked else {}
        (d / config).write_text(json.dumps(body), encoding="utf-8")
    return d


# ----------------------------------------------------------------------
# absent is not uncovered
# ----------------------------------------------------------------------


def test_an_agent_that_was_never_installed_is_absent_not_missing(home):
    """The bug that trained everyone to ignore a degraded beat.

    `hooks[name] = False` meant both "removed" and "never here", so a developer
    who does not use Claude Code degraded their own heartbeat forever. A fleet
    that learns the tamper signal is always on has no tamper signal.
    """
    _install(home, ".cursor", "hooks.json")
    states = hook_coverage.coverage()
    assert states["cursor"] == hook_coverage.COVERED
    assert states["claude"] == hook_coverage.ABSENT
    assert hook_coverage.uncovered(states) == []


def test_an_installed_agent_without_our_hook_is_the_incident(home):
    _install(home, ".cursor", "hooks.json")
    _install(home, ".qwen", "settings.json", hooked=False)
    assert hook_coverage.coverage()["qwen"] == hook_coverage.UNCOVERED
    assert hook_coverage.uncovered() == ["qwen"]


def test_a_config_we_never_touched_does_not_count_as_coverage(home):
    """The user owns settings.json. Presence of the file proves nothing; our
    marker inside it is the only thing that does."""
    d = _install(home, ".claude", "settings.json", hooked=False)
    (d / "settings.json").write_text(json.dumps({"theme": "dark"}), encoding="utf-8")
    assert hook_coverage.coverage()["claude"] == hook_coverage.UNCOVERED


def test_a_pre_rename_install_still_counts(home):
    d = _install(home, ".cursor", "hooks.json", hooked=False)
    (d / "hooks.json").write_text(
        json.dumps({"hooks": {"cmd": "python agentaudit_ingest.py cursor hook"}}),
        encoding="utf-8",
    )
    assert hook_coverage.coverage()["cursor"] == hook_coverage.COVERED


def test_env_overrides_are_honoured(home, monkeypatch, tmp_path):
    """Qwen and Kimi relocate their config. Checking the default path on a
    machine that moved it would report absent for an agent that is running."""
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "settings.json").parent.mkdir(parents=True, exist_ok=True)
    (elsewhere / "settings.json").write_text(
        json.dumps({"hooks": {"cmd": "agentmetry_ingest.py qwen hook"}}), encoding="utf-8"
    )
    monkeypatch.setenv("QWEN_HOME", str(elsewhere))
    assert hook_coverage.coverage()["qwen"] == hook_coverage.COVERED


# ----------------------------------------------------------------------
# unknown is not covered
# ----------------------------------------------------------------------


def test_codex_installed_without_hooks_is_uncovered(home):
    """The gap that prompted this file, and the correction that followed it.

    Codex was first recorded as uncheckable because it has no PowerShell
    installer. It has a documented path all the same:
    adapters/codex/hooks.agentmetry.json merges into ~/.codex/hooks.json. A
    missing installer is not a missing config path, and calling this `unknown`
    would have hidden a real `uncovered`, which is the finding.
    """
    _install(home, ".cursor", "hooks.json")
    _install(home, ".codex", None)  # Codex present, no hooks.json
    states = hook_coverage.coverage()
    assert states["codex"] == hook_coverage.UNCOVERED
    assert hook_coverage.uncovered(states) == ["codex"]
    assert hook_coverage.unverified(states) == []


def test_codex_with_the_shipped_adapter_merged_is_covered(home):
    _install(home, ".codex", "hooks.json")
    assert hook_coverage.coverage()["codex"] == hook_coverage.COVERED


def test_antigravity_is_found_in_either_of_its_two_locations(home):
    """Antigravity 2.0 usually runs from ~/.gemini/antigravity/scratch rather
    than the repo, so its installer writes both. Checking only one would report
    a recorded agent as unrecorded. Its command is a .cmd wrapper, not the
    ingest script, so the default marker alone would also miss it."""
    d = home / ".gemini" / "antigravity" / "scratch" / ".agents"
    d.mkdir(parents=True)
    (d / "hooks.json").write_text(
        json.dumps({"hooks": [{"command": "agentmetry_antigravity_hook.cmd"}]}),
        encoding="utf-8",
    )
    assert hook_coverage.coverage()["antigravity"] == hook_coverage.COVERED


def test_an_agent_directory_with_no_hook_file_at_all_is_uncovered(home):
    _install(home, ".qoder", None)
    assert hook_coverage.coverage()["qoder"] == hook_coverage.UNCOVERED


def test_gemini_cli_alone_is_not_an_uncovered_antigravity(home):
    """~/.gemini is shared. Gemini CLI keeps settings.json there and nothing of
    Antigravity's. Reading the directory as Antigravity degraded the beat of
    every Gemini CLI user for an agent they never installed."""
    _install(home, ".gemini", "settings.json", hooked=False)
    states = hook_coverage.coverage()
    assert states["antigravity"] == hook_coverage.ABSENT
    assert "antigravity" not in hook_coverage.uncovered(states)


def test_antigravity_installed_without_our_hook_is_still_the_incident(home):
    """The fix must not hide the real finding: Antigravity's own data directory
    is there and no hook of ours is."""
    _install(home, ".gemini/antigravity", None)
    assert hook_coverage.coverage()["antigravity"] == hook_coverage.UNCOVERED


def test_our_antigravity_hook_counts_as_presence(home):
    """A hook file we wrote means somebody installed for Antigravity, even
    before Antigravity has written its own data directory."""
    d = _install(home, ".gemini/config", None)
    (d / "hooks.json").write_text(
        json.dumps({"hooks": [{"command": "agentmetry_antigravity_hook.cmd"}]}),
        encoding="utf-8",
    )
    assert hook_coverage.coverage()["antigravity"] == hook_coverage.COVERED


# ----------------------------------------------------------------------
# the service-profile trap
# ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "profile",
    [
        r"C:\Windows\System32\config\systemprofile",
        r"C:\Windows\ServiceProfiles\LocalService",
        "/c/windows/system32/config/systemprofile",
    ],
)
def test_a_service_profile_reports_unknown_not_healthy(monkeypatch, profile):
    """The failure a 25-seat MSI rollout would hit on day one.

    The MSI runs the service as LocalSystem, so Path.home() is the SYSTEM
    profile. Hooks get written there, found there, and reported installed, while
    no developer's IDE reads that directory. Answering confidently from that
    profile would attest full coverage for a fleet recording nothing.
    """
    from pathlib import Path as _P

    monkeypatch.setattr(hook_coverage.Path, "home", staticmethod(lambda: _P(profile)))
    assert hook_coverage.is_service_profile()
    states = hook_coverage.coverage()
    assert set(states.values()) == {hook_coverage.UNKNOWN}
    assert not any(hook_coverage.hook_flags(states).values())


# ----------------------------------------------------------------------
# what the heartbeat publishes
# ----------------------------------------------------------------------


def test_the_beat_keeps_the_published_field_names(home):
    """`heartbeat.hooks.cursor` is written into shipped Splunk and Sigma rules,
    the enterprise TA, and whatever customers wrote themselves. New surfaces are
    added beside those keys; the keys themselves do not move or change meaning."""
    _install(home, ".cursor", "hooks.json")
    facts = heartbeat.attestation()
    assert facts["hooks"]["cursor"] is True
    assert facts["hooks"]["claude"] is False
    assert set(facts["hook_coverage"]) == {s.name for s in hook_coverage.SURFACES}
    assert facts["hook_profile"] == "user"


def test_an_uninstalled_agent_does_not_degrade_the_beat(home):
    _install(home, ".cursor", "hooks.json")
    event = heartbeat.build_heartbeat_event("2026-08-19T10:00:00+00:00")
    assert event["action"]["outcome"] == "success"


def test_a_removed_hook_degrades_and_names_the_agent(home):
    _install(home, ".cursor", "hooks.json")
    _install(home, ".qoder", "settings.json", hooked=False)
    event = heartbeat.build_heartbeat_event("2026-08-19T10:00:00+00:00")
    assert event["action"]["outcome"] == "degraded"
    assert "qoder" in event["action"]["reason"]


def test_codex_present_and_unhooked_degrades_and_is_named(home):
    """Silence is how Codex stayed missing from the attestation for months. An
    installed agent that nothing is recording is the incident, and it has to
    reach the reason a responder actually reads."""
    _install(home, ".cursor", "hooks.json")
    _install(home, ".codex", None)
    event = heartbeat.build_heartbeat_event("2026-08-19T10:00:00+00:00")
    assert event["action"]["outcome"] == "degraded"
    assert "codex" in event["action"]["reason"]


def test_a_service_profile_degrades_the_beat(monkeypatch):
    from pathlib import Path as _P

    monkeypatch.setattr(
        hook_coverage.Path,
        "home",
        staticmethod(lambda: _P(r"C:\Windows\System32\config\systemprofile")),
    )
    event = heartbeat.build_heartbeat_event("2026-08-19T10:00:00+00:00")
    assert event["action"]["outcome"] == "degraded"
    assert "service profile" in event["action"]["reason"]


# ----------------------------------------------------------------------
# the anti-drift pin
# ----------------------------------------------------------------------


def test_every_installer_has_a_surface():
    """The registry must not fall behind hook_bootstrap again.

    Cursor and Claude were checked for months while installers shipped for four
    more agents. Nothing failed, because nothing compared the two lists. This
    does.
    """
    import agentmetry.core.audit.hook_bootstrap as bootstrap

    installers = {
        name[len("install_") : -len("_global_hooks")]
        for name in dir(bootstrap)
        if name.startswith("install_") and name.endswith("_global_hooks")
    }
    known = {s.name for s in hook_coverage.SURFACES}
    assert installers <= known, f"installer with no coverage surface: {installers - known}"


# ----------------------------------------------------------------------
# The exit-code contract a deployment tool depends on
# ----------------------------------------------------------------------


def test_hooks_status_exit_codes_are_the_deployment_contract(home, monkeypatch, capsys):
    """Intune Remediations key on the exit code, not on the words.

    A detection script that parsed `doctor` output would work until somebody
    reworded a line, and a fleet coverage check that breaks silently on a
    wording change is worse than no check at all. So the codes are pinned here:
    0 compliant, 1 remediable, 2 undeterminable.
    """
    from agentmetry.cli import _hooks_status

    _install(home, ".cursor", "hooks.json")
    assert _hooks_status() == 0

    _install(home, ".codex", None)  # present, unhooked
    assert _hooks_status() == 1

    from pathlib import Path as _P

    monkeypatch.setattr(
        hook_coverage.Path,
        "home",
        staticmethod(lambda: _P(r"C:\Windows\System32\config\systemprofile")),
    )
    # Undeterminable is its own code, never folded into either of the others.
    # Reporting a service profile as compliant would be the lie this whole
    # subsystem exists to prevent; reporting it as remediable would loop a
    # remediation forever against something installing hooks cannot fix.
    assert _hooks_status() == 2


# ----------------------------------------------------------------------
# present, and nothing here can record it
# ----------------------------------------------------------------------


def _install_vibe(root, marker="config.toml"):
    root.mkdir(parents=True, exist_ok=True)
    (root / marker).write_text("", encoding="utf-8")
    return root


def test_vibe_on_the_machine_is_named_as_unrecordable(home):
    """Vibe ran a 25-agent review on the dogfood machine and the trail held
    nothing from it, while every coverage line stayed quiet."""
    _install_vibe(home / ".vibe")
    assert [a.surface.name for a in hook_coverage.unrecordable()] == ["vibe"]


def test_vibe_is_not_a_coverage_surface(home):
    """`uncovered` degrades the beat and makes `hooks status` exit 1, which
    promises a fix that does not exist for an agent with no adapter."""
    _install_vibe(home / ".vibe")
    assert "vibe" not in hook_coverage.coverage()
    assert "vibe" not in {s.name for s in hook_coverage.SURFACES}


def test_vibe_does_not_degrade_the_beat_or_the_deployment_contract(home):
    from agentmetry.cli import _hooks_status

    _install(home, ".cursor", "hooks.json")
    _install_vibe(home / ".vibe")
    event = heartbeat.build_heartbeat_event("2026-12-02T10:00:00+00:00")
    assert event["action"]["outcome"] == "success"
    assert _hooks_status() == 0, "remediation would rerun an install that cannot help"


def test_a_bare_dot_vibe_directory_is_not_vibe(home):
    """`.vibe` is a generic name. Vibe's own files are the presence signal."""
    (home / ".vibe").mkdir()
    assert hook_coverage.unrecordable() == []


def test_vibe_history_alone_counts_as_presence(home):
    _install_vibe(home / ".vibe", marker="vibehistory")
    assert [a.surface.name for a in hook_coverage.unrecordable()] == ["vibe"]


def test_vibe_home_is_honoured(home, monkeypatch, tmp_path):
    elsewhere = _install_vibe(tmp_path / "elsewhere" / "vibe-state")
    monkeypatch.setenv("VIBE_HOME", str(elsewhere))
    found = hook_coverage.unrecordable()
    assert [a.surface.name for a in found] == ["vibe"]
    assert found[0].surface.directory() == elsewhere


def test_a_blind_service_profile_claims_nothing_about_vibe(monkeypatch):
    monkeypatch.setattr(hook_coverage, "profile_blind", lambda: True)
    assert hook_coverage.unrecordable() == []


def test_every_unrecordable_agent_names_where_support_is_tracked():
    for agent in hook_coverage.UNRECORDABLE:
        assert agent.tracking.startswith("https://github.com/blitzcrieg1/agentmetry/issues/")
        assert agent.surface.presence, "a directory name alone is not presence"
