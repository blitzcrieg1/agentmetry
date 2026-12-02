"""Doctor must be green for a recorder-only install (no vault, no drivers).

Regression for the 2026-07-20 review: doctor hard-failed on a missing demo
vault / drivers.json — governed-runtime residue — while the SIEM captured
perfectly. Beta gate #2 is "doctor green on three Windows 11 machines", so the
exit code has to reflect the product, not the optional demo runtime.
"""

from __future__ import annotations

import json

from pathlib import Path

from agentmetry.core.diagnostics.doctor import run_doctor


def _codes(report, severity):
    return {f.code for f in report.findings if f.severity == severity}


def test_missing_vault_is_not_a_failure(tmp_path: Path):
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    assert "vault" not in _codes(report, "fail")
    assert "drivers" not in _codes(report, "fail")
    # The optional runtime being absent is reported as skipped, not broken.
    assert any(
        f.code == "vault" and f.severity == "ok" and "skipped" in f.message
        for f in report.findings
    )


def test_vault_findings_never_fail(tmp_path: Path):
    # A present-but-empty vault (no drivers.json) may warn, never fail.
    (tmp_path / ".system").mkdir(parents=True)
    report = run_doctor(vault_path=tmp_path)
    vault_codes = {"vault", "drivers", "drivers_portable", "drivers_absolute", "drivers_schema"}
    assert not (vault_codes & _codes(report, "fail"))


def test_siem_checks_present_and_ordered_first(tmp_path: Path):
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    codes = [f.code for f in report.findings]
    # The recorder's own health comes first; the optional vault comes last.
    assert codes.index("dlp") < codes.index("vault")
    assert codes.index("tool_policy") < codes.index("vault")
    for expected in ("orchestrator", "data", "dlp", "tool_policy", "detection", "trail", "hooks"):
        assert expected in codes, f"missing SIEM check: {expected}"


def test_manifests_load_in_repo_checkout(tmp_path: Path):
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    ok_codes = _codes(report, "ok")
    assert "dlp" in ok_codes, "shipped DLP manifest should load"
    assert "tool_policy" in ok_codes, "shipped tool policy manifest should load"
    assert "detection" in ok_codes, "shipped detection manifest should load"


def test_triage_backlog_is_reported_but_never_fatal(tmp_path: Path):
    """An unanswered detection is a task for the operator, not a broken install."""
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    assert "triage" not in _codes(report, "fail")
    assert "triage" in {f.code for f in report.findings}


def test_no_dispositions_at_all_is_called_out(tmp_path: Path):
    """The default state is the one worth naming: detection without response."""
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    triage = next(f for f in report.findings if f.code == "triage")
    assert triage.severity == "warn"
    assert "not that anyone acted" in triage.message


def test_a_dispositioned_finding_turns_the_check_green(tmp_path: Path):
    from agentmetry.core.audit.detection.disposition import get_disposition_store

    get_disposition_store().record(
        correlation_id="s1", rule_id="r1", status="resolved", note="fixed"
    )
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    triage = next(f for f in report.findings if f.code == "triage")
    assert triage.severity == "ok"
    assert "0 still open" in triage.message


# --- exposure: the combination that shipped in the MSI ------------------------
#
# The API used to skip authentication when no key was set, and the enterprise
# MSI reached an open door by setting AGENTMETRY_HOST=0.0.0.0 without one. The
# per-install token is now on by default; conftest turns it off for the suite,
# so these tests run as an install with AGENTMETRY_AUTH_DISABLED=1 would.
# test_auth_default.py covers the default.

def _finding(report, code):
    return next(f for f in report.findings if f.code == code)


def test_loopback_with_auth_disabled_warns_rather_than_fails(tmp_path: Path, monkeypatch):
    """It used to be "[OK] (no API key needed)". Loopback is not a boundary."""
    monkeypatch.delenv("AGENTMETRY_HOST", raising=False)
    from agentmetry.core.config import settings

    monkeypatch.setattr(settings, "api_key", "")
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    assert _finding(report, "exposure").severity == "warn"


def test_open_bind_without_a_key_fails_the_doctor(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("AGENTMETRY_HOST", "0.0.0.0")
    from agentmetry.core.config import settings

    monkeypatch.setattr(settings, "api_key", "")
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    finding = _finding(report, "exposure")
    assert finding.severity == "fail", "an unauthenticated remote API must fail"
    assert "NO API key" in finding.message


def test_open_bind_with_a_key_is_allowed(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("AGENTMETRY_HOST", "0.0.0.0")
    from agentmetry.core.config import settings

    monkeypatch.setattr(settings, "api_key", "s3cret")
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    assert _finding(report, "exposure").severity == "ok"


def test_a_lan_address_counts_as_exposed(tmp_path: Path, monkeypatch):
    """0.0.0.0 is not the only way to be reachable."""
    monkeypatch.setenv("AGENTMETRY_HOST", "192.168.1.50")
    from agentmetry.core.config import settings

    monkeypatch.setattr(settings, "api_key", "")
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    assert _finding(report, "exposure").severity == "fail"


def test_ipv6_loopback_is_not_exposed(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("AGENTMETRY_HOST", "::1")
    from agentmetry.core.config import settings

    monkeypatch.setattr(settings, "api_key", "")
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    assert _finding(report, "exposure").severity == "warn", "loopback, but authentication is off"


def test_doctor_output_is_ascii_safe():
    """`doctor` is now a command inside the MSI, run on a cp1252 console.

    An em-dash in a finding renders as a replacement character there, which
    makes a security warning look like a corrupted install. Same failure the
    enterprise build scripts had.
    """
    source = Path("agentmetry/core/diagnostics/doctor.py").resolve()
    offenders = sorted({c for c in source.read_text(encoding="utf-8") if ord(c) > 127})
    assert not offenders, f"doctor.py contains non-ASCII: {offenders}"


# ----------------------------------------------------------------------
# Anchor coverage
# ----------------------------------------------------------------------


def _anchor_report(trail: Path):
    from agentmetry.core.diagnostics.doctor import DoctorReport, _check_anchors

    report = DoctorReport()
    _check_anchors(report, trail)
    return report


def _trail_with(tmp_path: Path, n: int) -> Path:
    from agentmetry.core.audit import trail_chain

    path = tmp_path / "t.jsonl"
    for i in range(n):
        trail_chain.append_chained_line(path, {"tool": "read_file", "n": i})
    return path


def test_unanchored_trail_says_nothing_at_all(tmp_path: Path, monkeypatch):
    """Silence is the feature.

    Every fresh install is unanchored and the chain still does real work, so a
    daily warning would nag about a legitimate choice. Nags are what teach an
    operator to stop reading doctor output, and this report only works if it is
    read.
    """
    monkeypatch.setattr("agentmetry.core.config.settings.anchor_log_path", "")
    assert _anchor_report(_trail_with(tmp_path, 4)).findings == []


def test_anchored_trail_reports_its_coverage(tmp_path: Path, monkeypatch):
    from agentmetry.core.audit import trail_anchor

    trail = _trail_with(tmp_path, 4)
    log = tmp_path / "elsewhere" / "a.jsonl"
    trail_anchor.FileAnchorSink(log).publish(trail_anchor.build_checkpoint(trail))
    monkeypatch.setattr("agentmetry.core.config.settings.anchor_log_path", str(log))

    findings = _anchor_report(trail).findings
    assert [f.severity for f in findings] == ["ok"]
    assert "anchored through record 4" in findings[0].message


def test_a_configured_anchor_log_that_is_missing_warns(tmp_path: Path, monkeypatch):
    """An intention that stopped working is not a choice.

    The operator believes they are covered. Staying quiet here would be the
    one silence that costs something.
    """
    monkeypatch.setattr(
        "agentmetry.core.config.settings.anchor_log_path", str(tmp_path / "gone.jsonl")
    )
    findings = _anchor_report(_trail_with(tmp_path, 4)).findings
    assert [f.severity for f in findings] == ["warn"]
    assert "does not exist" in findings[0].message


def test_a_contradicted_anchor_is_a_hard_failure(tmp_path: Path, monkeypatch):
    import json

    from agentmetry.core.audit import trail_anchor

    trail = _trail_with(tmp_path, 4)
    log = tmp_path / "a.jsonl"
    forged = trail_anchor.build_checkpoint(trail)
    log.write_text(
        json.dumps({**forged.to_dict(), "root_sha256": "0" * 64}) + "\n", encoding="utf-8"
    )
    monkeypatch.setattr("agentmetry.core.config.settings.anchor_log_path", str(log))

    report = _anchor_report(trail)
    assert [f.severity for f in report.findings] == ["fail"]
    assert report.exit_code == 1


# ----------------------------------------------------------------------
# MCP inventory
# ----------------------------------------------------------------------


def _mcp_report(tmp_path, monkeypatch, document):
    import json as _json

    from agentmetry.core.config import settings
    from agentmetry.core.diagnostics.doctor import DoctorReport, _check_mcp

    monkeypatch.setattr("os.path.expanduser", lambda p: str(tmp_path))
    monkeypatch.setattr(settings, "audit_export_path", tmp_path / "audit-forward.jsonl")
    cfg = tmp_path / ".cursor" / "mcp.json"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(_json.dumps(document), encoding="utf-8")
    report = DoctorReport()
    _check_mcp(report)
    return report


def test_no_mcp_servers_reports_nothing(tmp_path, monkeypatch):
    """The common case. A machine with no MCP servers has nothing to say."""
    from agentmetry.core.config import settings
    from agentmetry.core.diagnostics.doctor import DoctorReport, _check_mcp

    monkeypatch.setattr("os.path.expanduser", lambda p: str(tmp_path))
    monkeypatch.setattr(settings, "audit_export_path", tmp_path / "audit-forward.jsonl")
    report = DoctorReport()
    _check_mcp(report)
    assert report.findings == []


def test_pinned_servers_report_ok(tmp_path, monkeypatch):
    report = _mcp_report(
        tmp_path, monkeypatch,
        {"mcpServers": {"a": {"command": "npx", "args": ["-y", "a@1.0.0"]}}},
    )
    assert [f.severity for f in report.findings] == ["ok"]
    assert "all pinned" in report.findings[0].message


def test_an_unpinned_server_warns_and_never_fails(tmp_path, monkeypatch):
    """A risk posture is not a broken install.

    Failing the exit code over somebody else's packaging decision would make
    doctor unusable as the health check an MDM rollout wires into.
    """
    report = _mcp_report(
        tmp_path, monkeypatch,
        {"mcpServers": {"a": {"command": "npx", "args": ["-y", "sentry-mcp"]}}},
    )
    assert [f.severity for f in report.findings] == ["warn"]
    assert report.exit_code == 0


# ---------------------------------------------------------------- first-run hints
#
# A fresh `pip install agentmetry` was told to run `python scripts/demo.py` and
# to "copy from .env.example". Neither file ships in the wheel, so the first two
# instructions a stranger read were ones they could not follow.


def test_a_pip_install_is_not_told_to_copy_a_file_it_does_not_have(tmp_path: Path, monkeypatch):
    from agentmetry.core import paths

    monkeypatch.setattr(paths, "is_checkout", lambda: False)
    monkeypatch.setattr(paths, "env_file", lambda: tmp_path / ".env")
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    env = [f for f in report.findings if f.code == "env"]
    assert env and env[0].severity == "ok"
    assert ".env.example" not in env[0].message
    assert "defaults" in env[0].message


def test_a_checkout_without_a_env_is_pointed_at_its_example(tmp_path: Path, monkeypatch):
    from agentmetry.core import paths

    monkeypatch.setattr(paths, "is_checkout", lambda: True)
    monkeypatch.setattr(paths, "env_file", lambda: tmp_path / ".env")
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    env = [f for f in report.findings if f.code == "env"]
    assert env and env[0].severity == "warn"
    assert str(paths.PACKAGE_PARENT / ".env.example") in env[0].message


def test_no_trail_names_commands_an_install_actually_has(tmp_path: Path, monkeypatch):
    from agentmetry.core.config import settings

    monkeypatch.setattr(settings, "audit_export_path", tmp_path / "audit-forward.jsonl")
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    trail = [f for f in report.findings if f.code == "trail"]
    assert trail and trail[0].severity == "warn"
    assert "agentmetry demo" in trail[0].message
    assert "agentmetry hooks install" in trail[0].message
    assert "scripts/" not in trail[0].message


# --- what doctor claims about capture (audit 2026-10-17) ----------------------
# A fresh install with no recorder running was told "Recording" and "capture is
# reaching the trail", and a wheel user was pointed at install.ps1. Each line
# claimed more than the check behind it can know.


def test_hook_coverage_says_installed_not_recording(tmp_path: Path, monkeypatch):
    from agentmetry.core.diagnostics import hook_coverage

    monkeypatch.setattr(hook_coverage, "is_service_profile", lambda: False)
    monkeypatch.setattr(hook_coverage, "coverage", lambda: {"claude": hook_coverage.COVERED})
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    hooks = [f.message for f in report.findings if f.code == "hooks"]
    assert any(m.startswith("Hooks installed for: claude") for m in hooks)
    assert not any("Recording" in m for m in hooks), "a file check cannot see events arrive"


def test_an_unhooked_agent_is_fixed_with_a_command_a_pip_install_has(tmp_path: Path, monkeypatch):
    """0.10.0 told a pip install to run scripts/install_<agent>_hooks.ps1,
    which exists only in a git checkout."""
    from agentmetry.core.diagnostics import hook_coverage

    monkeypatch.setattr(hook_coverage, "is_service_profile", lambda: False)
    monkeypatch.setattr(hook_coverage, "coverage", lambda: {"cursor": hook_coverage.UNCOVERED})
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    msg = next(f.message for f in report.findings if "NOT recorded" in f.message)
    assert "agentmetry hooks install" in msg
    assert "install_<agent>" not in msg and "antigravity" not in msg.lower()

    monkeypatch.setattr(
        hook_coverage, "coverage", lambda: {"antigravity": hook_coverage.UNCOVERED}
    )
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    msg = next(f.message for f in report.findings if "NOT recorded" in f.message)
    assert "install_antigravity_hooks.ps1" in msg, "the one agent hooks install does not write"


def test_an_empty_spool_does_not_claim_capture_works(tmp_path: Path, monkeypatch):
    from agentmetry.core.audit import spool

    monkeypatch.setattr(spool, "spool_depth", lambda: 0)
    monkeypatch.setattr(spool, "expired_path", lambda: tmp_path / "none.jsonl")
    monkeypatch.setattr(spool, "rejected_path", lambda: tmp_path / "none-rejected.jsonl")
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    msg = _finding(report, "spool").message
    assert msg == "No pending hook spool"


def test_rejected_spool_rows_are_reported(tmp_path: Path, monkeypatch):
    """Rows refused for a missing signature must not vanish from view either."""
    from agentmetry.core.audit import spool

    rejected = tmp_path / "hook-spool.rejected.jsonl"
    rejected.write_text('{"payload": {}}\n', encoding="utf-8")
    monkeypatch.setattr(spool, "spool_depth", lambda: 0)
    monkeypatch.setattr(spool, "expired_path", lambda: tmp_path / "none.jsonl")
    monkeypatch.setattr(spool, "rejected_path", lambda: rejected)
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    finding = _finding(report, "spool")
    assert finding.severity == "warn"
    assert str(rejected) in finding.message


def test_a_wheel_install_is_not_told_to_run_install_ps1(tmp_path: Path, monkeypatch):
    from agentmetry.core.audit import hook_bootstrap

    monkeypatch.setattr(hook_bootstrap, "hook_target", lambda *_a, **_k: "console")
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    msg = _finding(report, "hook_enforcement").message
    assert "install.ps1" not in msg
    assert "AGENTMETRY_TOOL_POLICY_MODE=block" in msg


def test_a_checkout_still_gets_the_install_script_hint(tmp_path: Path, monkeypatch):
    from agentmetry.core.audit import hook_bootstrap

    monkeypatch.setattr(hook_bootstrap, "hook_target", lambda *_a, **_k: "repo")
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    assert "install.ps1 -ToolPolicyBlock" in _finding(report, "hook_enforcement").message


def test_no_wildcard_trusted_host_says_nothing(tmp_path: Path, monkeypatch):
    from agentmetry.core.config import settings

    monkeypatch.setattr(settings, "trusted_hosts", "devbox.corp.example")
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    assert not [f for f in report.findings if f.code == "trusted_hosts"]


def test_a_wildcard_trusted_host_with_auth_off_fails(tmp_path: Path, monkeypatch):
    """The operator's own start script ran this way: no Host check and no token,
    so a page that rebinds its domain to 127.0.0.1 could rewrite the record."""
    from agentmetry.core import auth
    from agentmetry.core.config import settings

    monkeypatch.setattr(settings, "trusted_hosts", "*")
    monkeypatch.setattr(settings, "api_key", "")
    monkeypatch.setattr(auth, "auth_is_disabled", lambda: True)
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    finding = _finding(report, "trusted_hosts")
    assert finding.severity == "fail"
    assert "rebind" in finding.message


def test_a_wildcard_trusted_host_with_auth_on_warns(tmp_path: Path, monkeypatch):
    from agentmetry.core import auth
    from agentmetry.core.config import settings

    monkeypatch.setattr(settings, "trusted_hosts", "*")
    monkeypatch.setattr(auth, "auth_is_disabled", lambda: False)
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    assert _finding(report, "trusted_hosts").severity == "warn"


class _StatusResponse:
    def __init__(self, forwarding: dict) -> None:
        self._body = json.dumps({"forwarding": forwarding}).encode()

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        return None


def _forwarding_report(monkeypatch, forwarding: dict, *, reachable: bool = True):
    import urllib.request

    from agentmetry.core.diagnostics import doctor

    monkeypatch.setattr(doctor.settings, "api_key", "fixture-key")
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=0: _StatusResponse(forwarding))
    report = doctor.DoctorReport()
    report.orchestrator_reachable = reachable
    doctor._check_forwarding(report, "http://127.0.0.1:58881")
    return report


def test_a_stalled_destination_is_a_warning_without_its_url_path(monkeypatch):
    # Since 401/403/404/407 hold the cursor, a revoked token stops delivery
    # until someone fixes it; doctor is where that has to show (2026-11-05).
    report = _forwarding_report(monkeypatch, {"webhook": {
        "failing_since": 1.0, "failing_for_seconds": 42.0, "forwarded": 3, "dead_lettered": 0,
        "last_error": "https://ingest.example.com/v1/inbox/aitnb_fixture answered HTTP 401",
    }})
    warning = next(f for f in report.findings if f.code == "forwarding")
    assert warning.severity == "warn"
    assert "42 s" in warning.message and "HTTP 401" in warning.message
    assert "https://ingest.example.com/..." in warning.message
    assert "aitnb_fixture" not in warning.message


def test_a_healthy_destination_is_ok(monkeypatch):
    report = _forwarding_report(monkeypatch, {"splunk": {
        "failing_since": None, "failing_for_seconds": 0.0, "forwarded": 12, "dead_lettered": 0, "last_error": "",
    }})
    assert "forwarding" in _codes(report, "ok")


def test_no_reachable_recorder_means_no_forwarding_line(monkeypatch):
    report = _forwarding_report(monkeypatch, {"webhook": {"failing_since": 1.0}}, reachable=False)
    assert "forwarding" not in {f.code for f in report.findings}


# --- an agent on the machine that no adapter records (#555) -------------------


def test_doctor_names_an_agent_it_cannot_record(tmp_path: Path, monkeypatch):
    """Mistral Vibe ran on the dogfood machine with nothing recorded and no
    doctor line saying so. The warning says the install cannot fix it, so
    nobody runs `hooks install` expecting it to."""
    from agentmetry.core.diagnostics import hook_coverage
    from agentmetry.core.diagnostics.doctor import report_payload

    vibe = next(a for a in hook_coverage.UNRECORDABLE if a.surface.name == "vibe")
    monkeypatch.setattr(hook_coverage, "unrecordable", lambda: [vibe])
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    found = [f for f in report.findings if f.code == "hooks_unrecordable"]
    assert len(found) == 1 and found[0].severity == "warn"
    assert "Mistral Vibe" in found[0].message
    assert "cannot fix" in found[0].message
    assert "/issues/555" in found[0].message
    payload = report_payload(report)
    assert payload["hooks_unrecordable"] == ["vibe"]
    assert "vibe" not in payload["hooks"], "hooks keeps the vocabulary an install can fix"


def test_doctor_says_nothing_when_no_unrecordable_agent_is_present(tmp_path: Path, monkeypatch):
    from agentmetry.core.diagnostics import hook_coverage

    monkeypatch.setattr(hook_coverage, "unrecordable", lambda: [])
    report = run_doctor(vault_path=tmp_path / "no-such-vault")
    assert not [f for f in report.findings if f.code == "hooks_unrecordable"]
    assert report.hooks_unrecordable == []
