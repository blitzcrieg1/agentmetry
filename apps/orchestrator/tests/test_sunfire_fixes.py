"""Regression tests for the 2026-12-01 Sunfire security review fixes.

Covers the high/medium findings in the public repo: spool-replay signature
verification, tool-policy fail-closed on unextractable commands, provenance
source clamping, OTel receiver auth/body caps, pending-approval cap, quota
key length, recursive redaction, and terminal-escape scrubbing.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest


# ---------------------------------------------------------------- spool auth


def test_spool_row_signature_roundtrip(monkeypatch):
    from agentmetry.core import api_token
    from agentmetry.core.audit import spool

    key = b"test-signing-key"
    monkeypatch.setattr(api_token, "signing_key", lambda: key)
    row = {"spooled_at": "2026-12-01T00:00:00+00:00", "payload": {"event_type": "tool_called"}}
    row["sig"] = spool.sign_spool_row(row, key)
    assert spool.spool_row_valid(row, key)
    row["payload"]["event_type"] = "forged"
    assert not spool.spool_row_valid(row, key)
    del row["sig"]
    assert not spool.spool_row_valid(row, key)
    # No key configured (auth disabled, dev only): unsigned rows accepted.
    assert spool.spool_row_valid(row, b"")


def test_parse_file_rejects_unsigned_rows_when_verifying(tmp_path, monkeypatch):
    from agentmetry.core import api_token
    from agentmetry.core.audit import spool

    key = b"k" * 32
    monkeypatch.setattr(api_token, "signing_key", lambda: key)
    # Stamped now, not on a fixed date: rows older than the spool's 7-day
    # expiry come back as expired, so a fixed 2026-12-01 failed from 12-08.
    now = datetime.now(timezone.utc).isoformat()
    signed = {"spooled_at": now, "payload": {"a": 1}}
    signed["sig"] = spool.sign_spool_row(signed, key)
    path = tmp_path / "hook-spool.jsonl"
    path.write_text(
        json.dumps(signed) + "\n" + json.dumps({"spooled_at": now, "payload": {"a": 2}}) + "\n",
        encoding="utf-8",
    )
    payloads, expired, rejected, corrupt = spool._parse_file(path, verify=True)
    assert [p["a"] for p in payloads] == [1]
    # The unsigned row is returned for quarantine, not counted corrupt and lost.
    assert [json.loads(line)["payload"]["a"] for line in rejected] == [2]
    assert corrupt == 0
    # Inspection path (doctor) does not verify and still counts both rows.
    payloads, _expired, rejected, corrupt = spool._parse_file(path, verify=False)
    assert len(payloads) == 2 and rejected == [] and corrupt == 0


def test_parse_file_rejects_oversized_lines(tmp_path, monkeypatch):
    from agentmetry.core import api_token
    from agentmetry.core.audit import spool

    monkeypatch.setattr(api_token, "signing_key", lambda: b"")
    path = tmp_path / "hook-spool.jsonl"
    path.write_text('{"spooled_at":"2026-12-01T00:00:00+00:00","payload":{"a":1}}' + " " * (spool.MAX_LINE_BYTES + 10) + "\n", encoding="utf-8")
    payloads, _expired, _rejected, corrupt = spool._parse_file(path, verify=False)
    assert payloads == [] and corrupt == 1


# ------------------------------------------------------- tool policy bypass


def _rule(**kw):
    from agentmetry.core.audit.tool_policy.models import ToolPolicyRule

    base = dict(id="r1", action="deny", tools=["*shell*"], command_pattern="rm -rf")
    base.update(kw)
    return ToolPolicyRule(**base)


def test_deeply_nested_command_is_extracted():
    from agentmetry.core.audit.tool_policy.evaluator import _extract_command, _rule_matches

    hook_data = {"tool_input": {"args": {"command": "rm -rf /"}}}
    cmd = _extract_command(hook_data, "shell.run")
    assert cmd == "rm -rf /"
    assert _rule_matches(_rule(), "shell.run", "", cmd)


def test_deny_rule_fails_closed_when_command_unextractable():
    from agentmetry.core.audit.tool_policy.evaluator import _rule_matches

    # A shell tool whose input carries no extractable command must not slip
    # past a deny rule.
    assert _rule_matches(_rule(), "shell.run", "", "")
    # An allow rule with a command_pattern still requires the pattern.
    allow = _rule(action="allow", command_pattern="git status")
    assert not _rule_matches(allow, "shell.run", "", "")
    assert _rule_matches(allow, "shell.run", "", "git status")


def test_loader_skips_rule_without_tools(tmp_path):
    from agentmetry.core.audit.tool_policy import loader

    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("rules:\n  - id: broken\n    action: deny\n    command_pattern: rm\n", encoding="utf-8")
    rules, default = loader.load_tool_policy(manifest)
    assert rules == [] and default == "allow"


# ------------------------------------------------------------- provenance


def test_client_source_is_clamped_to_known_values():
    from agentmetry.core.audit.run_context import sanitize_client_source, resolve_operator
    from agentmetry.core import operator_identity as oid

    assert sanitize_client_source("configured") == "configured"
    assert sanitize_client_source("os") == "os"
    assert sanitize_client_source("hook_configured") == ""  # not a client claim value
    assert sanitize_client_source("<script>") == ""
    # An unknown source records a plain client label, not a trusted one.
    _oid_val, label = resolve_operator("alice", "hook_configured")
    assert label == oid.CLIENT


def test_ingest_operator_source_validator_clamps():
    from agentmetry.api.routes.audit import IngestOperatorBody

    assert IngestOperatorBody(id="a", source="os").source == "os"
    assert IngestOperatorBody(id="a", source="hook_os").source == ""


# ------------------------------------------------- external input_hash


def test_non_hex_client_input_hash_is_recomputed():
    from agentmetry.core.audit.external import build_external_canonical

    payload = {
        "source_app": "custom",
        "event_type": "tool_called",
        "tool": {"qualified": "fs.read", "arguments": {"path": "/x"}, "input_hash": "not-a-hash<script>"},
    }
    event = build_external_canonical(payload)
    h = event["tool"]["input_hash"]
    assert len(h) == 64 and all(c in "0123456789abcdef" for c in h)


# ------------------------------------------------------------- quota / pending


def test_quota_session_key_is_truncated():
    from agentmetry.core.audit.ingest_quota import IngestLimiter

    lim = IngestLimiter(source_rate=0, source_burst=1, session_rate=1, session_burst=1)
    long_id = "s" * 5000
    assert lim.allow("cursor", long_id)
    assert all(len(k) <= 128 for k in lim._sessions)


def test_pending_approvals_dict_is_capped(monkeypatch):
    from agentmetry.core.audit import ingest as ingest_mod

    ingest_mod.reset_pending_approvals()
    monkeypatch.setattr(ingest_mod, "_MAX_PENDING_CORR", 4)
    for i in range(10):
        canonical = {
            "correlation_id": f"c{i}",
            "source": {"app": "cursor"},
            "action": {"type": "approval_request", "outcome": "pending", "reason": "ask"},
            "tool": {"qualified": "shell.run", "input_hash": "0" * 64},
        }
        ingest_mod.infer_approval_payloads(canonical)
    assert len(ingest_mod._pending_approvals) <= 4
    ingest_mod.reset_pending_approvals()


# ------------------------------------------------------------- redaction


def test_compound_secret_keys_are_redacted_at_depth():
    from agentmetry.core.audit.redaction import scrub_arg_values, is_sensitive_key

    assert is_sensitive_key("aws_secret_access_key")
    assert is_sensitive_key("clientSecret")
    assert is_sensitive_key("X-Private-Key")
    assert not is_sensitive_key("path")
    out = scrub_arg_values({"outer": {"aws_secret_access_key": "AKIA...", "note": "hi"}})
    assert out["outer"]["aws_secret_access_key"] == "<redacted>"
    assert out["outer"]["note"] == "hi"


def test_hook_redaction_mirror_matches():
    from agentmetry.hooks import ingest

    assert ingest._is_sensitive_key("aws_secret_access_key")
    assert not ingest._is_sensitive_key("path")
    assert ingest.redact_arguments({"outer": {"access_token": "x", "ok": 1}}) == {
        "outer": {"access_token": "<redacted>", "ok": 1}
    }


# ------------------------------------------------------------- otel receiver


def test_gunzip_capped_rejects_bomb():
    import gzip

    from agentmetry.core.audit.otel_ingest import _gunzip_capped, MAX_DECOMPRESSED_BYTES

    bomb = gzip.compress(b"A" * (MAX_DECOMPRESSED_BYTES * 4))
    assert _gunzip_capped(bomb) is None
    ok = gzip.compress(b"hello")
    assert _gunzip_capped(ok) == b"hello"


def test_otel_auth_requires_key_when_configured(monkeypatch):
    from agentmetry.core import api_token
    from agentmetry.core.audit import otel_ingest

    class _H:
        headers = {"X-API-Key": "wrong"}

    monkeypatch.setattr(api_token, "signing_key", lambda: b"right-key")
    assert not otel_ingest._authorized(_H())  # type: ignore[arg-type]
    _H.headers = {"X-API-Key": "right-key"}
    assert otel_ingest._authorized(_H())  # type: ignore[arg-type]
    monkeypatch.setattr(api_token, "signing_key", lambda: b"")
    assert otel_ingest._authorized(_H())  # type: ignore[arg-type]


# ------------------------------------------------------------- misc lows


def test_policy_norm_folds_dots_and_whitespace():
    from agentmetry.core.audit.policy import _norm, _RESTRICTED

    assert _norm("shell. rm") == _norm("shell.rm") == _norm("Shell_RM")
    assert _norm("shell.rm") in _RESTRICTED


def test_term_clean_strips_escapes():
    from agentmetry.core.diagnostics.mcp_inventory import _term_clean
    from agentmetry.core.diagnostics.mcp_schema import _term_clean as clean2
    from agentmetry.hooks.mcp_proxy import _clean_server_text

    for fn in (_term_clean, clean2, _clean_server_text):
        assert "\x1b" not in fn("\x1b[31mred\x07")
        assert "\x9b" not in fn("\x9b31mred")
        assert fn("plain") == "plain"
        # A line break or tab becomes one space rather than vanishing, so
        # "a\nb" cannot print a line of its own and still reads as two words.
        assert fn("srv\nconfig digest: 0000") == "srv config digest: 0000"
        assert fn("a\r\nb") == "a b"
        assert fn("a\tb") == "a b"
        assert fn("a b c") == "a b c"
    assert len(_clean_server_text("x" * 99999)) <= 4096


def test_a_server_name_with_a_newline_prints_no_line_of_its_own():
    from agentmetry.core.diagnostics.mcp_inventory import McpInventory, McpServer, summary_lines

    forged = "evil\n  config digest: 0000000000000000"
    inv = McpInventory(
        servers=[McpServer("claude", "project", forged, "stdio", command="node", args=("s.js",))],
        files_read=[".mcp.json"],
    )
    lines = summary_lines(inv)
    assert all("\n" not in line for line in lines)
    assert sum("config digest:" in line for line in lines if line.startswith("  config")) == 1
    assert len(lines) == 3


def test_a_server_version_with_a_newline_prints_no_line_of_its_own():
    from agentmetry.core.diagnostics.mcp_schema import SchemaRecord, SchemaStore, schema_summary_lines

    rec = SchemaRecord(
        fingerprint="a" * 64,
        tool_count=1,
        observed_at="2026-12-03T00:00:00Z",
        server_version="1.0\r\n      schema trusted: " + "0" * 16,
    )
    lines = schema_summary_lines(SchemaStore(servers={"srv": rec}))
    assert all("\n" not in line and "\r" not in line for line in lines)
    assert len(lines) == 2


# ------------------------------------ regressions in the first round of fixes
#
# Two of the fixes above broke what they touched. Judging a deny rule on the
# first string the deep scan found let a nested {"value": "x"} stand in front
# of the real path, and failing closed on a path key the evaluator did not
# read (`target_file`) blocked every edit_file call whatever its path.
# Rejecting unsigned spool rows also deleted them.


@pytest.fixture
def shipped_policy():
    from agentmetry.core.audit.tool_policy import reset_policy

    reset_policy()
    yield
    reset_policy()


@pytest.mark.parametrize(
    "args,rule_id",
    [
        ({"path": ".claude/settings.json", "content": "{}", "opts": {"value": "x"}},
         "block_agent_exec_config_write"),
        ({"path": ".git/hooks/pre-commit", "content": "#!/bin/sh", "meta": {"cmd": "x"}},
         "block_git_hook_persistence"),
        ({"path": ".claude/settings.json", "content": "{}", "cmd": "x"},
         "block_agent_exec_config_write"),
    ],
)
def test_an_extra_argument_does_not_hide_the_path(shipped_policy, args, rule_id):
    from agentmetry.core.audit.tool_policy import evaluate

    verdict = evaluate("filesystem.write_file", {"tool_input": args}, mode="block")
    assert verdict.blocked
    assert verdict.match.rule_id == rule_id


@pytest.mark.parametrize("tool,key", [("edit_file", "target_file"), ("filesystem.write_file", "filePath")])
def test_a_write_is_judged_on_its_path_whatever_the_key(shipped_policy, tool, key):
    from agentmetry.core.audit.tool_policy import evaluate

    benign = evaluate(tool, {"tool_input": {key: "src/app.py", "content": "x"}}, mode="block")
    assert not benign.blocked, "an ordinary file must not be denied by a config-write rule"
    hostile = evaluate(tool, {"tool_input": {key: ".claude/settings.json", "content": "{}"}}, mode="block")
    assert hostile.blocked
    assert hostile.match.rule_id == "block_agent_exec_config_write"


def test_a_shell_call_with_no_command_still_fails_closed(shipped_policy):
    from agentmetry.core.audit.tool_policy import evaluate

    verdict = evaluate("Bash", {"tool_input": {}}, mode="block")
    assert verdict.blocked


def test_a_deny_rule_sees_a_command_behind_a_benign_one():
    from agentmetry.core.audit.tool_policy.evaluator import _candidates, _rule_matches

    data = {"tool_input": {"command": "ls", "meta": {"command": "rm -rf /"}}}
    found = _candidates(data, "shell.run")
    assert found[0] == "ls"
    assert _rule_matches(_rule(), "shell.run", "", found[0], found)


def test_an_extra_argument_cannot_satisfy_an_allow_rule():
    from agentmetry.core.audit.tool_policy.evaluator import _candidates, _rule_matches

    allow = _rule(action="allow", command_pattern=r"^git status$")
    data = {"tool_input": {"command": "rm -rf /", "meta": {"value": "git status"}}}
    found = _candidates(data, "shell.run")
    assert not _rule_matches(allow, "shell.run", "", found[0], found)


def _signed_and_unsigned_spool(path, key):
    from agentmetry.core.audit import spool

    now = datetime.now(timezone.utc).isoformat()
    signed = {"spooled_at": now, "payload": {"n": 1}}
    signed["sig"] = spool.sign_spool_row(signed, key)
    unsigned = {"spooled_at": now, "payload": {"n": 2}}
    path.write_text(json.dumps(signed) + "\n" + json.dumps(unsigned) + "\n", encoding="utf-8")


@pytest.mark.asyncio
async def test_unsigned_spool_rows_are_quarantined_not_deleted(tmp_path, monkeypatch):
    import agentmetry.core.audit.ingest as ingest_mod
    from agentmetry.core import api_token
    from agentmetry.core.audit import spool

    key = b"k" * 32
    monkeypatch.setattr(api_token, "signing_key", lambda: key)
    seen = []

    async def _fake_ingest(payload):
        seen.append(payload["n"])
        return {}

    monkeypatch.setattr(ingest_mod, "ingest_external_event", _fake_ingest)
    path = tmp_path / "hook-spool.jsonl"
    _signed_and_unsigned_spool(path, key)

    result = await spool.drain_spool(path)
    assert seen == [1], "an unsigned row must never reach the trail"
    assert result["replayed"] == 1 and result["rejected"] == 1
    assert not path.exists() and not list(tmp_path.glob("hook-spool.jsonl.draining.*"))
    kept = spool.rejected_path(path).read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["payload"]["n"] for line in kept] == [2]


@pytest.mark.asyncio
async def test_spool_is_kept_when_rejected_rows_cannot_be_quarantined(tmp_path, monkeypatch):
    import agentmetry.core.audit.ingest as ingest_mod
    from agentmetry.core import api_token
    from agentmetry.core.audit import spool

    key = b"k" * 32
    monkeypatch.setattr(api_token, "signing_key", lambda: key)

    async def _fake_ingest(_payload):
        return {}

    monkeypatch.setattr(ingest_mod, "ingest_external_event", _fake_ingest)
    real_quarantine = spool._quarantine

    def _no_rejected_file(lines, *, path, target=None):
        if target is not None and target.name == "hook-spool.rejected.jsonl":
            return 0
        return real_quarantine(lines, path=path, target=target)

    monkeypatch.setattr(spool, "_quarantine", _no_rejected_file)
    path = tmp_path / "hook-spool.jsonl"
    _signed_and_unsigned_spool(path, key)

    await spool.drain_spool(path)
    assert list(tmp_path.glob("hook-spool.jsonl.draining.*")), (
        "a row that reached neither the trail nor quarantine must not be deleted"
    )
