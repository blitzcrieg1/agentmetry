"""Tests for unrecognised hook handling vs deliberately unrecorded hooks (#392)."""

from __future__ import annotations

import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from agentmetry.core import paths
from agentmetry.core.diagnostics import doctor
from agentmetry.hooks import ingest


# ---------------------------------------------------------------------------
# Per-mapper recognition: known recorded, deliberately skipped, unrecognised
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source, known_event, data, unknown_event",
    [
        ("cursor", "preToolUse", {"tool_name": "Shell", "tool_input": {"command": "ls"}}, "PreToolUse"),
        ("claude", "PreToolUse", {"tool_name": "Bash", "tool_input": {"command": "ls"}}, "preToolUse"),
        ("codex", "PreToolUse", {"tool_name": "Bash", "tool_input": {"command": "ls"}}, "NoSuchHook"),
        ("copilot", "preToolUse", {"toolName": "bash", "toolArgs": {"command": "ls"}}, "NoSuchHook"),
        (
            "antigravity",
            "PreToolUse",
            {"conversationId": "c1", "toolCall": {"name": "run_command", "args": {"command": "ls"}}},
            "NoSuchHook",
        ),
        ("qwen", "PreToolUse", {"tool_name": "Bash", "tool_input": {"command": "ls"}}, "NoSuchHook"),
        ("kimi", "PreToolUse", {"tool_name": "Bash", "tool_input": {"command": "ls"}}, "NoSuchHook"),
        ("qoder", "PreToolUse", {"tool_name": "Bash", "tool_input": {"command": "ls"}}, "NoSuchHook"),
        ("codebuddy", "PreToolUse", {"tool_name": "Bash", "tool_input": {"command": "ls"}}, "NoSuchHook"),
    ],
)
def test_each_mapper_recognises_known_events_and_flags_unknown_ones(
    monkeypatch: pytest.MonkeyPatch,
    source: str,
    known_event: str,
    data: dict,
    unknown_event: str,
):
    monkeypatch.setenv("AGENTMETRY_SOURCE_APP", source)

    payload, mapper, eff, known = ingest.resolve_hook(known_event, data)
    assert mapper == source
    assert eff == known_event
    assert payload is not None
    assert known is True

    bad_payload, bad_mapper, bad_eff, bad_known = ingest.resolve_hook(unknown_event, {})
    assert bad_mapper == source
    assert bad_eff == unknown_event
    assert bad_payload is None
    assert bad_known is False


def test_copilot_accepts_both_cli_camel_and_vscode_pascal_names(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AGENTMETRY_SOURCE_APP", "copilot")
    for event in ("sessionStart", "SessionStart", "agentStop", "Stop", "userPromptSubmitted"):
        payload, _, _, known = ingest.resolve_hook(event, {"sessionId": "s1"})
        assert payload is not None
        assert known is True


@pytest.mark.parametrize("source", ["claude", "qwen", "kimi", "qoder", "codebuddy"])
def test_claude_family_non_permission_notification_is_known_not_unrecognised(
    monkeypatch: pytest.MonkeyPatch,
    source: str,
    capsys: pytest.CaptureFixture[str],
):
    """Notification with idle_prompt/auth_success is deliberately not recorded."""
    monkeypatch.setenv("AGENTMETRY_SOURCE_APP", source)
    stdin_payload = json.dumps({"hook_event_name": "Notification", "notification_type": "idle_prompt"})
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin_payload))
    monkeypatch.setattr(ingest, "post_ingest", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("should not post")))

    rc = ingest.hook_main("Notification")
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert not paths.unrecognised_hooks_path().exists()


@pytest.mark.parametrize(
    "hook_name, stdin_data",
    [
        ("PreToolUse", {"conversationId": "c1"}),
        ("PostInvocation", {"conversationId": "c1"}),
        ("PostToolUse", {}),
    ],
)
def test_antigravity_toolless_known_hooks_are_deliberately_skipped_not_unrecognised(
    monkeypatch: pytest.MonkeyPatch,
    hook_name: str,
    stdin_data: dict,
    capsys: pytest.CaptureFixture[str],
):
    monkeypatch.setenv("AGENTMETRY_SOURCE_APP", "antigravity")
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(stdin_data)))
    monkeypatch.setattr(ingest, "post_ingest", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("should not post")))

    rc = ingest.hook_main(hook_name)
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert not paths.unrecognised_hooks_path().exists()


# ---------------------------------------------------------------------------
# hook_main: exits 0, warns on stderr, records ONLY hook name (never payload)
# ---------------------------------------------------------------------------


def test_unrecognised_hook_exits_zero_warns_and_never_records_payload(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    monkeypatch.delenv("AGENTMETRY_SOURCE_APP", raising=False)
    secret_marker = "SUPER_SECRET_CREDENTIAL_DO_NOT_RECORD_999"
    stdin_payload = json.dumps({"tool_input": {"token": secret_marker}, "extra": secret_marker})
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin_payload))

    rc = ingest.hook_main("PreToolUse")
    assert rc == 0

    captured = capsys.readouterr()
    assert "unrecognised hook 'PreToolUse'" in captured.err
    assert "cursor" in captured.err
    assert secret_marker not in captured.err
    assert captured.out == ""

    log_path = paths.unrecognised_hooks_path()
    assert log_path.is_file()
    raw = log_path.read_text(encoding="utf-8")
    assert secret_marker not in raw
    entry = json.loads(raw.strip())
    assert set(entry.keys()) == {"timestamp_utc", "source_app", "hook_name"}
    assert entry["source_app"] == "cursor"
    assert entry["hook_name"] == "PreToolUse"


def test_unrecognised_hook_sanitizes_control_characters_in_name(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    monkeypatch.setenv("AGENTMETRY_SOURCE_APP", "cursor")
    monkeypatch.setattr("sys.stdin", io.StringIO("{}"))

    rc = ingest.hook_main("Bad\nHook\rName")
    assert rc == 0
    _ = capsys.readouterr()

    lines = paths.unrecognised_hooks_path().read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert "\n" not in entry["hook_name"]
    assert entry["hook_name"] == "Bad Hook Name"


# ---------------------------------------------------------------------------
# doctor: warns when unrecognised hook names happened recently
# ---------------------------------------------------------------------------


def test_doctor_ok_when_no_unrecognised_hooks_recorded():
    report = doctor.DoctorReport()
    doctor._check_unrecognised_hooks(report)
    assert len(report.findings) == 1
    assert report.findings[0].code == "unrecognised_hooks"
    assert report.findings[0].severity == "ok"
    assert report.hooks_unrecognised == []


def test_doctor_warns_on_recent_unrecognised_hooks_and_ignores_stale_or_corrupt(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
):
    log_path = paths.unrecognised_hooks_path()
    stale_ts = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    recent_ts = datetime.now(timezone.utc).isoformat()
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(
        "\n".join([
            "not valid json",
            json.dumps({"timestamp_utc": stale_ts, "source_app": "cursor", "hook_name": "OldHook"}),
            json.dumps({"timestamp_utc": recent_ts, "source_app": "cursor", "hook_name": "PreToolUse"}),
            json.dumps({"timestamp_utc": recent_ts, "source_app": "cursor", "hook_name": "PreToolUse"}),
            json.dumps({"timestamp_utc": recent_ts, "source_app": "claude", "hook_name": "NoSuchHook"}),
        ])
        + "\n",
        encoding="utf-8",
    )

    report = doctor.run_doctor(vault_path=tmp_path / "no-such-vault")
    finding = next(f for f in report.findings if f.code == "unrecognised_hooks")
    assert finding.severity == "warn"
    assert "3 unrecognised hook event(s)" in finding.message
    assert "cursor:PreToolUse (2x)" in finding.message
    assert "claude:NoSuchHook (1x)" in finding.message
    assert "OldHook" not in finding.message

    payload = doctor.report_payload(report)
    assert len(payload["hooks_unrecognised"]) == 2
    assert payload["hooks_unrecognised"][0]["hook_name"] == "PreToolUse"
    assert payload["hooks_unrecognised"][0]["count"] == 2
