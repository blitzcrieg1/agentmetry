"""Gateway retry evidence stays separate from downstream execution evidence."""

from __future__ import annotations

import json

import pytest

from agentmetry.core.audit.external import build_external_canonical
from agentmetry.core.audit.gateway_evidence import (
    build_downstream_execution_event,
    normalize_downstream_execution,
    normalize_gateway_receipt,
)


def test_gateway_receipt_is_bounded_and_allowlisted():
    receipt = normalize_gateway_receipt({
        "run_id": "run-1", "status": "reused_existing_run",
        "provenance": "gateway_reported", "idempotency_key": "must-not-survive",
        "response_body": "must-not-survive",
    })
    assert receipt == {
        "run_id": "run-1", "status": "reused_existing_run",
        "provenance": "gateway_reported",
    }


@pytest.mark.parametrize("raw", [
    {"run_id": "", "status": "succeeded", "provenance": "gateway_reported"},
    {"run_id": "x" * 257, "status": "succeeded", "provenance": "gateway_reported"},
    {"run_id": "run-1", "status": "anything", "provenance": "gateway_reported"},
    {"run_id": "run-1", "status": "succeeded", "provenance": "harness_reported"},
    {"run_id": "run\n1", "status": "succeeded", "provenance": "gateway_reported"},
])
def test_invalid_gateway_receipts_are_dropped(raw):
    assert normalize_gateway_receipt(raw) == {}


def test_external_attempt_keeps_optional_receipt_without_changing_legacy_shape():
    payload = {
        "source_app": "cursor", "event_type": "tool_called",
        "correlation_id": "session-1",
        "tool": {
            "qualified": "Shell.run", "input_hash": "a" * 64,
            "receipt": {
                "run_id": "gateway-run-2", "status": "reused_existing_run",
                "provenance": "gateway_reported", "request_body": "secret",
            },
        },
    }
    event = build_external_canonical(payload)
    assert event["tool"]["receipt"] == {
        "run_id": "gateway-run-2", "status": "reused_existing_run",
        "provenance": "gateway_reported",
    }
    legacy = build_external_canonical({
        "source_app": "cursor", "event_type": "tool_called",
        "tool": {"qualified": "Shell.run"},
    })
    assert "receipt" not in legacy["tool"]


def test_external_ingest_routes_tool_execution_as_independent_event():
    event = build_external_canonical({
        "event_type": "tool_execution", "source_app": "runner",
        "correlation_id": "same-session",
        "execution": {
            "id": "exec-ingest", "key": "f" * 64, "status": "succeeded",
            "provenance": "downstream_observed",
        },
    })
    assert event["action"]["type"] == "tool_execution"
    assert event["execution"]["id"] == "exec-ingest"


def test_invalid_tool_execution_is_not_misclassified_as_a_tool_call():
    with pytest.raises(ValueError, match="invalid downstream execution"):
        build_external_canonical({"event_type": "tool_execution", "execution": {}})


def test_downstream_execution_requires_its_own_id_and_opaque_key():
    execution = normalize_downstream_execution({
        "id": "exec-1", "key": "b" * 64, "status": "succeeded",
        "provenance": "downstream_observed", "run_id": "not-used",
    })
    assert execution == {
        "id": "exec-1", "key": "b" * 64, "status": "succeeded",
        "provenance": "downstream_observed",
    }
    assert normalize_downstream_execution({
        "id": "exec-1", "key": "not-a-digest", "status": "succeeded",
        "provenance": "downstream_observed",
    }) == {}


def test_unknown_execution_is_explicit_without_fabricating_a_key():
    assert normalize_downstream_execution({
        "id": "observation-1", "status": "unknown", "provenance": "unknown",
    }) == {
        "id": "observation-1", "status": "unknown", "provenance": "unknown",
    }


def test_downstream_execution_event_is_first_class_and_not_join_dependent():
    event = build_downstream_execution_event({
        "source_app": "cursor", "correlation_id": "same-session",
        "execution": {
            "id": "exec-c", "key": "c" * 64, "status": "succeeded",
            "provenance": "downstream_observed",
        },
    })
    assert event is not None
    assert event["action"] == {"type": "tool_execution", "outcome": "success", "reason": ""}
    assert event["execution"]["id"] == "exec-c"
    assert event["execution"]["key"] == "c" * 64
    assert "tool" not in event
    assert "run_id" not in event["execution"]


def _attempt(run_id: str | None, status: str | None) -> dict:
    tool = {"qualified": "remote.run", "input_hash": "d" * 64}
    if run_id and status:
        tool["receipt"] = {
            "run_id": run_id, "status": status, "provenance": "gateway_reported",
        }
    return build_external_canonical({
        "source_app": "cursor", "event_type": "tool_called",
        "correlation_id": "trace-session", "tool": tool,
    })


@pytest.fixture
def traces():
    # Downstream observations are independent of the attempt/receipt records.
    def execution(identifier: str, key: str, status: str = "succeeded") -> dict:
        return build_downstream_execution_event({
            "source_app": "runner", "correlation_id": "trace-session",
            "execution": {
                "id": identifier, "key": key * 64, "status": status,
                "provenance": "downstream_observed",
            },
        })

    return {
        "A": {
            "attempts": [_attempt(None, None), _attempt("R1", "reused_existing_run")],
            "executions": [execution("exec-A", "a")],
        },
        "B": {
            "attempts": [_attempt("R1", "failed"), _attempt("R2", "succeeded")],
            "executions": [
                execution("exec-B1", "b", "failed"),
                execution("exec-B2", "c", "succeeded"),
            ],
        },
        "C": {
            "attempts": [_attempt(None, None), _attempt(None, None)],
            "executions": [execution("exec-C", "e")],
        },
    }


@pytest.mark.parametrize(("name", "attempt_count", "execution_count", "receipt_count"), [
    ("A", 2, 1, 1), ("B", 2, 2, 2), ("C", 2, 1, 0),
])
def test_synthetic_retry_traces(name, attempt_count, execution_count, receipt_count, traces):
    trace = traces[name]
    assert len(trace["attempts"]) == attempt_count
    assert len(trace["executions"]) == execution_count
    assert sum("receipt" in attempt.get("tool", {}) for attempt in trace["attempts"]) == receipt_count
    assert all(item["action"]["type"] == "tool_execution" for item in trace["executions"])
    # The independent execution records remain countable even when no attempt
    # has a receipt (Trace C); correlation_id is not their primary key.
    assert len({item["execution"]["id"] for item in trace["executions"]}) == execution_count


def test_trace_c_never_disappears_when_joined_receipts_are_absent(traces):
    trace = traces["C"]
    assert all("receipt" not in attempt["tool"] for attempt in trace["attempts"])
    assert len(trace["executions"]) == 1
    assert trace["executions"][0]["execution"]["id"] == "exec-C"
    assert trace["executions"][0]["execution"]["key"] == "e" * 64


def test_fixtures_contain_no_request_or_response_bodies_or_idempotency_keys(traces):
    serialized = json.dumps(traces).lower()
    assert "request_body" not in serialized
    assert "response_body" not in serialized
    assert "idempotency_key" not in serialized
