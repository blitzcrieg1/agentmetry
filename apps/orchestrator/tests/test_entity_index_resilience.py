"""Synthetic regressions for optional entity indexing at the recorder boundary."""

import logging
import sqlite3

import pytest
from fastapi.testclient import TestClient

from agentmetry.core.audit import entity_index
from agentmetry.core.audit.detection.live import observe
from agentmetry.core.config import settings
from test_entity_linked import DIGEST, event


def test_live_without_digest_never_opens_index(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("A digest-free live event opened the entity index")

    monkeypatch.setattr(entity_index, "EntityIndex", forbidden)
    observe(event("read", None))
    detections = observe(event("egress", None))
    assert any(d.rule_id == "credential-exfil" for d in detections)
    assert not entity_index.index_path().exists()


def test_live_digest_observation_never_syncs_the_trail(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("A live digest observation scanned the historical trail")

    monkeypatch.setattr(entity_index.EntityIndex, "sync", forbidden)
    observe(event("read"))
    detections = observe(event("egress"))
    assert any(d.rule_id == "credential-read-bound-egress" for d in detections)


def fail_index(monkeypatch, stage, error_type):
    def fail(*args, **kwargs):
        raise error_type("synthetic entity-index failure")

    if stage == "open":
        monkeypatch.setattr(entity_index, "EntityIndex", fail)
    else:
        monkeypatch.setattr(entity_index.EntityIndex, stage, fail)


@pytest.mark.parametrize(
    "stage,error_type",
    [
        ("open", sqlite3.DatabaseError),
        ("observe", sqlite3.OperationalError),
        ("matching_events", OSError),
    ],
)
def test_live_index_failure_preserves_other_rules(monkeypatch, caplog, stage, error_type):
    fail_index(monkeypatch, stage, error_type)
    with caplog.at_level(logging.WARNING):
        observe(event("read"))
        detections = observe(event("egress"))
    assert any(d.rule_id == "credential-exfil" for d in detections)
    assert "entity index" in caplog.text.lower()


@pytest.mark.parametrize(
    "stage,error_type",
    [
        ("open", sqlite3.OperationalError),
        ("sync", OSError),
        ("session_evidence", sqlite3.DatabaseError),
    ],
)
def test_historical_index_failure_preserves_detection_view(monkeypatch, caplog, stage, error_type):
    from agentmetry.api.main import app
    from agentmetry.core.audit.trail_db import get_trail_db

    monkeypatch.setattr(settings, "audit_export_enabled", True)
    monkeypatch.setattr(settings, "api_key", "")
    for e in (event("read", None), event("egress", None)):
        get_trail_db().insert(e)
    fail_index(monkeypatch, stage, error_type)
    with caplog.at_level(logging.WARNING):
        response = TestClient(app, raise_server_exceptions=False).get(
            "/api/v1/audit/detections/synthetic-session"
        )
    assert response.status_code == 200
    assert any(d["rule_id"] == "credential-exfil" for d in response.json()["detections"])
    assert "entity index" in caplog.text.lower()


def test_http_ingest_index_failure_keeps_recorded_events_and_legacy_detection(monkeypatch, caplog):
    from agentmetry.api.main import app
    from agentmetry.core.audit import ingest
    from agentmetry.core.audit.trail_db import get_trail_db
    from agentmetry.core.audit.trail_rotation import iter_lines
    import json

    monkeypatch.setattr(settings, "audit_export_enabled", True)
    monkeypatch.setattr(settings, "audit_ingest_enabled", True)
    monkeypatch.setattr(settings, "audit_sink", "file")
    monkeypatch.setattr(settings, "api_key", "")
    original_builder = ingest.build_external_canonical

    def synthetic_digest(payload):
        # Simulate already stamped canonical reader metadata. Production hook
        # capture and ingest transport remain outside this PR's scope.
        canonical = original_builder(payload)
        canonical["tool"]["file_digest"] = DIGEST
        return canonical

    monkeypatch.setattr(ingest, "build_external_canonical", synthetic_digest)
    fail_index(monkeypatch, "open", sqlite3.OperationalError)
    client = TestClient(app, raise_server_exceptions=False)
    recorded = []
    with caplog.at_level(logging.WARNING):
        for kind in ("read", "egress"):
            e = event(kind)
            response = client.post(
                "/api/v1/audit/ingest",
                json={
                    "source_app": "cursor",
                    "event_type": "tool_called",
                    "outcome": "success",
                    "correlation_id": e["correlation_id"],
                    "session_id": e["session_id"],
                    "timestamp_utc": e["timestamp_utc"],
                    "tool": e["tool"],
                },
            )
            stored_calls = [
                row
                for row in get_trail_db().session("synthetic-session")
                if row.get("action", {}).get("type") == "tool_called"
            ]
            assert len(stored_calls) == len(recorded) + 1
            assert response.status_code == 200
            recorded.append(response.json()["event_id"])
    rows = get_trail_db().session("synthetic-session")
    assert set(recorded) <= {row["event_id"] for row in rows}
    assert any(row.get("detection", {}).get("rule_id") == "credential-exfil" for row in rows)
    trail = [json.loads(line) for _, _, line in iter_lines(settings.audit_export_path)]
    assert set(recorded) <= {row["event"]["event_id"] for row in trail}
    assert "entity index" in caplog.text.lower()
