"""Regression tests for the 2026-12-01 Sunfire security review fixes.

Covers the high/medium findings in the public repo: spool-replay signature
verification, tool-policy fail-closed on unextractable commands, provenance
source clamping, OTel receiver auth/body caps, pending-approval cap, quota
key length, recursive redaction, and terminal-escape scrubbing.
"""

from __future__ import annotations

import json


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
    signed = {"spooled_at": "2026-12-01T00:00:00+00:00", "payload": {"a": 1}}
    signed["sig"] = spool.sign_spool_row(signed, key)
    path = tmp_path / "hook-spool.jsonl"
    path.write_text(
        json.dumps(signed) + "\n" + json.dumps({"spooled_at": "2026-12-01T00:00:00+00:00", "payload": {"a": 2}}) + "\n",
        encoding="utf-8",
    )
    payloads, expired, corrupt = spool._parse_file(path, verify=True)
    assert [p["a"] for p in payloads] == [1]
    assert corrupt == 1
    # Inspection path (doctor) does not verify and still counts both rows.
    payloads, _expired, corrupt = spool._parse_file(path, verify=False)
    assert len(payloads) == 2 and corrupt == 0


def test_parse_file_rejects_oversized_lines(tmp_path, monkeypatch):
    from agentmetry.core import api_token
    from agentmetry.core.audit import spool

    monkeypatch.setattr(api_token, "signing_key", lambda: b"")
    path = tmp_path / "hook-spool.jsonl"
    path.write_text('{"spooled_at":"2026-12-01T00:00:00+00:00","payload":{"a":1}}' + " " * (spool.MAX_LINE_BYTES + 10) + "\n", encoding="utf-8")
    payloads, _expired, corrupt = spool._parse_file(path, verify=False)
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
        assert fn("plain") == "plain"
    assert len(_clean_server_text("x" * 99999)) <= 4096
