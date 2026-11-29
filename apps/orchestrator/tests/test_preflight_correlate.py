"""Trail correlation aggregates counts and rule names; event contents are never read."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from agentmetry.core.scanner import correlate, preflight


def _make_trail(path: Path, root: Path) -> None:
    from agentmetry.core.audit.hashing import workspace_digest

    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE audit_events (id INTEGER PRIMARY KEY, event_id TEXT UNIQUE, "
        "correlation_id TEXT, session_id TEXT, timestamp_utc TEXT, action_type TEXT, "
        "action_outcome TEXT, source_app TEXT, tool_qualified TEXT, event_json TEXT)"
    )
    digest = workspace_digest(str(root))
    other = workspace_digest(str(root.parent / "elsewhere"))
    rows = [
        ("e1", "corr-1", "s1", "2026-11-28T10:00:00Z", "tool", "ok", "codex", "bash",
         json.dumps({"workspace_sha256": digest, "tool": {"input_hash": "synthetic-hash-1"}})),
        ("e2", "corr-1", "s1", "2026-11-28T10:01:00Z", "tool", "ok", "codex", "bash",
         json.dumps({"workspace_sha256": digest, "tool": {"input_hash": "synthetic-hash-2"}})),
        ("e3", "corr-2", "s2", "2026-11-28T11:00:00Z", "tool", "ok", "claude", "shell",
         json.dumps({"workspace_sha256": other, "tool": {"input_hash": "outside-hash"}})),
    ]
    conn.executemany("INSERT INTO audit_events VALUES (NULL,?,?,?,?,?,?,?,?,?)", rows)
    conn.commit()
    conn.close()


def _make_detections(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE live_emitted (correlation_id TEXT, rule_id TEXT, emitted_at TEXT, "
                 "PRIMARY KEY (correlation_id, rule_id))")
    conn.execute("INSERT INTO live_emitted VALUES ('corr-1', 'credential-exfil', '2026-11-28T10:02:00Z')")
    conn.execute("INSERT INTO live_emitted VALUES ('corr-2', 'other-rule', '2026-11-28T11:02:00Z')")
    conn.commit()
    conn.close()


def test_summarize_activity_counts_only_workspace_rows(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    trail = tmp_path / "trail.db"
    detections = tmp_path / "detections.db"
    _make_trail(trail, root)
    _make_detections(detections)
    summary = correlate.summarize_activity(root, trail_db=trail, detection_db=detections)
    assert summary["events"] == 2
    assert summary["sessions"] == 1
    assert summary["first_event_utc"] == "2026-11-28T10:00:00Z"
    assert summary["last_event_utc"] == "2026-11-28T10:01:00Z"
    assert summary["detections"] == {"credential-exfil": 1}
    rendered = json.dumps(summary) + "\n".join(correlate.activity_lines(summary))
    assert "synthetic-hash" not in rendered and "outside-hash" not in rendered
    assert str(root) not in rendered


def test_summarize_activity_missing_trail_db(tmp_path):
    summary = correlate.summarize_activity(tmp_path, trail_db=tmp_path / "none.db",
                                           detection_db=tmp_path / "none2.db")
    assert summary["events"] == 0 and "note" in summary


def test_preflight_with_trail_cli(monkeypatch, tmp_path, capsys):
    from agentmetry.cli import main

    (tmp_path / "package.json").write_text(json.dumps({"scripts": {"postinstall": "echo ok"}}),
                                           encoding="utf-8")
    fake = {"events": 5, "sessions": 2, "first_event_utc": "2026-11-28T10:00:00Z",
            "last_event_utc": "2026-11-28T11:00:00Z", "detections": {"some-rule": 1},
            "trail_db": "x", "detection_db": "y"}
    monkeypatch.setattr(correlate, "summarize_activity", lambda root: fake)
    assert main(["scan", "--preflight", str(tmp_path), "--with-trail", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["activity"]["events"] == 5 and out["activity"]["detections"] == {"some-rule": 1}
    assert main(["scan", "--with-trail", "npm:example"]) == 2


def test_preflight_report_activity_lines(tmp_path):
    report = preflight.PreflightReport(str(tmp_path))
    report.activity = {"events": 0, "sessions": 0, "detections": {}}
    text = "\n".join(report.lines())
    assert "Recorded activity" in text and "none" in text
