"""Synthetic reader-side digest correlation regressions."""

import pytest

from agentmetry.core.audit.detection import run_detections

RULE = "credential-read-bound-egress"
DIGEST = "a" * 64


def event(
    kind,
    digest=DIGEST,
    *,
    ts="2026-12-01T00:00:00Z",
    host="synthetic-host",
    corr="synthetic-session",
):
    read = kind == "read"
    return {
        "event_id": kind,
        "correlation_id": corr,
        "host_id": host,
        "session_id": corr,
        "timestamp_utc": ts,
        "action": {"type": "tool_called", "outcome": "success"},
        "tool": {
            "qualified": "cursor.Read" if read else "shell.run",
            "traits": ["credential_access"] if read else ["net_egress"],
            "mitre": {
                "technique_id": "T1552.001" if read else "T1071.001",
                "tactic_id": "TA0006" if read else "TA0011",
            },
            **({"file_digest": digest} if digest is not None else {}),
        },
    }


def found(events):
    return [d for d in run_detections(events) if d.rule_id == RULE]


@pytest.mark.parametrize("reverse", [False, True])
def test_matching_digest_beyond_sequence_window(reverse):
    events = [event("read", DIGEST.upper()), event("egress", ts="2026-12-03T00:00:00Z")]
    if reverse:
        events[0]["timestamp_utc"], events[1]["timestamp_utc"] = (
            events[1]["timestamp_utc"],
            events[0]["timestamp_utc"],
        )
    assert len(found(events)) == 1


@pytest.mark.parametrize("digest", [None, "b" * 64, "not-a-digest", "", 123, {"sha256": DIGEST}])
def test_missing_unrelated_or_invalid_digest_stays_quiet(digest):
    assert not found([event("read"), event("egress", digest)])


@pytest.mark.parametrize("field", ["tool-list", "net"])
def test_supported_digest_locations(field):
    egress = event("egress", None)
    if field == "tool-list":
        egress["tool"]["digests"] = [DIGEST]
    else:
        egress["net"] = {"file_digest": DIGEST}
    assert found([event("read"), egress])


@pytest.mark.parametrize("change", ["host", "session", "denied", "request", "write"])
def test_scope_and_success_boundaries(change):
    read, egress = event("read"), event("egress")
    if change == "host":
        egress["host_id"] = "different-host"
    elif change == "session":
        egress["correlation_id"] = "different-session"
    elif change == "denied":
        read["action"]["outcome"] = "denied"
    elif change == "request":
        read["tool"]["invocation"] = {"phase": "request"}
    else:
        read["tool"]["qualified"] = "cursor.Write"
    assert not found([read, egress])


def test_index_rebuild_restart_and_privacy(tmp_path):
    import json
    from agentmetry.core.audit.entity_index import EntityIndex

    trail, path = tmp_path / "trail.jsonl", tmp_path / "entities.db"
    read = event("read")
    read["agent"] = {"name": "synthetic-agent"}
    read["account"] = {"account_id": "synthetic-account", "email": "private@example.invalid"}
    read["tool"]["server"] = "synthetic-private-server"
    read["tool"]["arguments"] = {"path": "/synthetic/private/path"}
    read["tool"]["command"] = "SYNTHETIC-CONTENT-NOT-FOR-INDEX"
    read["net"] = {"host": "example.invalid", "port": 443}
    trail.write_text(json.dumps({"trail": {"seq": 1}, "event": read}) + "\n")
    with EntityIndex(path) as index:
        index.sync(trail)
        assert not index.matching_events("synthetic-host", "synthetic-session")
        kinds = {r[0] for r in index.conn.execute("SELECT DISTINCT kind FROM entities")}
        assert kinds == {
            "host",
            "session",
            "agent",
            "account",
            "mcp_server",
            "tool",
            "destination",
            "file_digest",
        }
    with trail.open("a") as f:
        f.write(json.dumps(event("egress", ts="2026-12-03T00:00:00Z")) + "\n")
    with EntityIndex(path) as index:
        index.sync(trail)
        index.sync(trail)
        assert found(index.matching_events("synthetic-host", "synthetic-session"))
        assert index.conn.execute("SELECT COUNT(*) FROM signals").fetchone()[0] == 2
        dump = " ".join(index.conn.iterdump())
        assert str(trail) not in dump
        for private in [
            "private@example.invalid",
            "/synthetic/private/path",
            "SYNTHETIC-CONTENT-NOT-FOR-INDEX",
            "synthetic-private-server",
        ]:
            assert private not in dump


def test_index_partial_lines_and_rotation(tmp_path):
    import json
    from agentmetry.core.audit.entity_index import EntityIndex
    from agentmetry.core.audit.trail_rotation import archive_dir

    trail, path = tmp_path / "trail.jsonl", tmp_path / "entities.db"
    archive = archive_dir(trail)
    archive.mkdir()
    (archive / "trail.000000000001-000000000001.jsonl").write_text(json.dumps(event("read")) + "\n")
    trail.write_text("invalid json\n" + json.dumps(event("egress")))
    with EntityIndex(path) as index:
        index.sync(trail)
        assert not index.matching_events("synthetic-host", "synthetic-session")
        with trail.open("a") as f:
            f.write("\n")
        index.sync(trail)
        assert found(index.matching_events("synthetic-host", "synthetic-session"))
        replacement = tmp_path / "replacement"
        replacement.write_text(json.dumps(event("read", "b" * 64)) + "\n")
        replacement.replace(trail)
        index.sync(trail)
        assert index.conn.execute("SELECT COUNT(*) FROM signals").fetchone()[0] == 3


def test_live_survives_event_eviction_and_restart(tmp_path, monkeypatch):
    import json
    from agentmetry.core.config import settings
    from agentmetry.core.audit.detection.live import observe, mark_detection_emitted
    from agentmetry.core.audit.detection.live_store import (
        get_live_store,
        reset_live_store_singleton,
    )

    monkeypatch.setattr(settings, "audit_export_enabled", True)
    settings.audit_export_path.write_text(json.dumps(event("read")) + "\n")
    # The read exists only in the durable trail, outside the bounded live cache.
    for i in range(501):
        get_live_store().append_event(
            "synthetic-session", {"event_id": f"noise-{i}", "correlation_id": "synthetic-session"}
        )
    reset_live_store_singleton()
    egress = event("egress", ts="2026-12-03T00:00:00Z")
    detections = [d for d in observe(egress) if d.rule_id == RULE]
    assert len(detections) == 1
    assert set(detections[0].event_ids) == {"read", "egress"}
    # A failed delivery leaves the match available even on an unrelated event.
    unrelated = event("unrelated", None, ts="2026-12-04T00:00:00Z")
    assert any(d.rule_id == RULE for d in observe(unrelated))
    mark_detection_emitted("synthetic-session", RULE)
    reset_live_store_singleton()
    assert not [d for d in observe(egress) if d.rule_id == RULE]


def test_input_hash_is_never_file_identity():
    read, egress = event("read", None), event("egress", None)
    for e in (read, egress):
        e["tool"]["input_hash"] = DIGEST
    assert not found([read, egress])


def test_schema_and_atlas_mapping():
    from agentmetry.core.audit.canonical import SCHEMA_VERSION
    from agentmetry.core.audit.detection.live import build_detection_event

    assert SCHEMA_VERSION == "1.4.0"
    detection = found([event("read"), event("egress")])[0]
    assert detection.technique_ids == ["T1552.001", "T1041"]
    canonical = build_detection_event(detection, event("egress"))
    assert canonical["detection"]["atlas"]["technique_id"] == "AML.T0086"


def test_http_server_reports_entity_detection(monkeypatch):
    import json
    import socket
    import threading
    import time
    import httpx
    import uvicorn
    from agentmetry.api.main import app
    from agentmetry.core.config import settings
    from agentmetry.core.audit.trail_db import get_trail_db

    monkeypatch.setattr(settings, "audit_export_enabled", True)
    monkeypatch.setattr(settings, "trusted_hosts", "127.0.0.1")
    monkeypatch.setattr(settings, "api_key", "")
    for corr, digest in [("synthetic-session", DIGEST), ("benign-session", "b" * 64)]:
        for e in [
            event("read", corr=corr),
            event("egress", digest, corr=corr, ts="2026-12-03T00:00:00Z"),
        ]:
            if corr == "synthetic-session":
                with settings.audit_export_path.open("a") as trail:
                    trail.write(json.dumps({"event": e}) + "\n")
            else:
                get_trail_db().insert(e)
    # Run the real HTTP application on an isolated ephemeral port. Lifespan is
    # off because installing IDE hooks is unrelated to this reader-only test.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        config = uvicorn.Config(app, log_level="critical", lifespan="off")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 5
            while not server.started and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert server.started
            url = f"http://127.0.0.1:{sock.getsockname()[1]}/api/v1/audit/detections/synthetic-session"
            response = httpx.get(url)
            assert response.status_code == 200
            detections = response.json()["detections"]
            assert any(d["rule_id"] == RULE for d in detections)
            benign = httpx.get(url.replace("synthetic-session", "benign-session"))
            assert benign.status_code == 200
            assert not any(d["rule_id"] == RULE for d in benign.json()["detections"])
        finally:
            server.should_exit = True
            thread.join(timeout=5)
            assert not thread.is_alive()


@pytest.mark.parametrize("established", [True, False])
def test_guard_network_egress_requires_established_connection(established):
    egress = event("egress", None)
    egress["action"]["type"] = "network_egress"
    egress["source"] = {"app": "agentmetry", "adapter": "guard"}
    egress["tool"] = {
        "qualified": "guard.egress",
        "arguments": {"connection_established": established},
    }
    egress["net"] = {"file_digest": DIGEST}
    assert bool(found([event("read"), egress])) == established


def test_live_digest_artifacts_keep_original_source_rows():
    from agentmetry.core.audit.detection.live import observe

    read, egress = event("read"), event("egress")
    read["tool"]["command"] = "synthetic-original-evidence"
    observe(read)
    detection = next(d for d in observe(egress) if d.rule_id == RULE)
    assert detection.artifacts["unavailable_count"] == 0
    assert detection.artifacts["items"][0]["tool"]["command"] == "synthetic-original-evidence"


def test_incremental_index_skips_unchanged_history(tmp_path, monkeypatch):
    import json
    from agentmetry.core.audit.entity_index import EntityIndex

    trail = tmp_path / "trail.jsonl"
    trail.write_text(json.dumps(event("read")) + "\n")
    with EntityIndex(tmp_path / "entities.db") as index:
        index.sync(trail)
        assert index.events_for_entity("file_digest", DIGEST) == ["read"]
        parsed = []
        original = index._add

        def capture(e):
            parsed.append(e["event_id"])
            original(e)

        monkeypatch.setattr(index, "_add", capture)
        changes = index.conn.total_changes
        index.sync(trail)
        assert index.conn.total_changes == changes
        assert parsed == []
        with trail.open("a") as f:
            f.write(json.dumps(event("egress")) + "\n")
        index.sync(trail)
        assert parsed == ["egress"]
        assert index.events_for_entity("file_digest", DIGEST) == ["egress", "read"]
