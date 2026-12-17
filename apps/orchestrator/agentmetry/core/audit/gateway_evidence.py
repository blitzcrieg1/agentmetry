"""Bounded gateway receipts and independent downstream execution observations.

A gateway receipt records only what the gateway reported for one attempt. It
never establishes that a downstream tool executed. Downstream executions are
separate events with their own execution identity and stable opaque key.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any

from agentmetry.core.audit.canonical import SCHEMA_VERSION
from agentmetry.core.audit.identity import identity_fields
from agentmetry.core.audit.run_context import actor_from_initiator, build_initiator, operator_from_payload

MAX_RECEIPT_ID = 256
_RECEIPT_STATUSES = frozenset({"succeeded", "reused_existing_run", "failed"})
_EXECUTION_STATUSES = frozenset({"succeeded", "failed", "unknown"})
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _printable_id(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= MAX_RECEIPT_ID
        and all("!" <= char <= "~" for char in value)
    )


def normalize_gateway_receipt(raw: object) -> dict[str, str]:
    """Return only the bounded gateway-reported receipt fields."""
    if not isinstance(raw, dict):
        return {}
    run_id = raw.get("run_id")
    status = raw.get("status")
    if (
        not _printable_id(run_id)
        or not isinstance(status, str)
        or status not in _RECEIPT_STATUSES
        or raw.get("provenance") != "gateway_reported"
    ):
        return {}
    return {
        "run_id": run_id,
        "status": status,
        "provenance": "gateway_reported",
    }


def normalize_downstream_execution(raw: object) -> dict[str, str]:
    """Validate an independent execution observation; never derive it from a receipt.

    Observed success/failure requires both a source execution ID and a SHA-256
    execution key. Unknown is explicit and may omit the key because no stable
    execution identity was observed.
    """
    if not isinstance(raw, dict):
        return {}
    execution_id = raw.get("id")
    status = raw.get("status")
    if (
        not _printable_id(execution_id)
        or not isinstance(status, str)
        or status not in _EXECUTION_STATUSES
    ):
        return {}
    if status == "unknown":
        if raw.get("provenance") != "unknown":
            return {}
        return {"id": execution_id, "status": "unknown", "provenance": "unknown"}
    key = raw.get("key")
    if (
        not isinstance(key, str)
        or not _SHA256.fullmatch(key)
        or raw.get("provenance") != "downstream_observed"
    ):
        return {}
    return {
        "id": execution_id,
        "key": key,
        "status": status,
        "provenance": "downstream_observed",
    }


def build_downstream_execution_event(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Build a first-class event independent of tool attempts and gateway receipts.

    correlation_id is retained only as optional context; consumers must count
    this event by its own execution id/key, not by joining to a gateway run ID.
    """
    execution = normalize_downstream_execution(payload.get("execution"))
    if not execution:
        return None
    source_app = payload.get("source_app")
    if not isinstance(source_app, str) or not re.fullmatch(r"[a-z0-9_.-]{1,64}", source_app):
        source_app = "unknown"
    status = execution["status"]
    outcome = {"succeeded": "success", "failed": "error", "unknown": "unknown"}[status]
    timestamp = payload.get("timestamp_utc")
    if not isinstance(timestamp, str) or not timestamp:
        timestamp = datetime.now(timezone.utc).isoformat()
    operator = operator_from_payload(payload)
    initiator = build_initiator(str(payload.get("triggered_by") or "manual"), operator)
    return {
        "schema_version": SCHEMA_VERSION,
        "event_id": str(uuid.uuid4()),
        "session_id": str(payload.get("session_id") or ""),
        "correlation_id": str(payload.get("correlation_id") or ""),
        "timestamp_utc": timestamp,
        **identity_fields(),
        "initiator": initiator,
        "actor": actor_from_initiator(initiator),
        "agent": {"name": source_app, "skill_id": ""},
        "model": {"id": source_app, "provider": source_app},
        "source_topic": f"external/{source_app}/tool_execution",
        "source": {"tier": "external", "app": source_app, "adapter": "execution_observer"},
        "action": {"type": "tool_execution", "outcome": outcome, "reason": ""},
        "execution": execution,
    }
