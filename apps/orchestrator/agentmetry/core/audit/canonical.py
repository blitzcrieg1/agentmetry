"""Map durable outbox rows to Agentmetry canonical events (schema v1.2.0)."""

from __future__ import annotations

import uuid
from typing import Any

from agentmetry.core.audit.atlas import attach_atlas
from agentmetry.core.audit.identity import identity_fields
from agentmetry.core.audit.mitre import get_mitre_mapping
from agentmetry.core.audit.run_context import actor_from_initiator, resolve_initiator
from agentmetry.core.bus.events import (
    DRIVER_FAILED,
    DRIVER_MOUNTED,
    RUN_APPROVAL_DENIED,
    RUN_APPROVAL_GRANTED,
    RUN_COMPLETED,
    RUN_FAILED,
    RUN_TERMINATED,
    RUN_STARTED,
    RUN_WAITING,
    TOOL_CALLED,
    TOOL_DENIED,
)
#: Canonical event schema version.
#:
#: 1.2.0 adds an optional `atlas` block on detection events. 1.3.0 adds an
#: optional `workspace_sha256` (SHA-256 of the session's workspace path, so
#: preflight reports can be correlated without the path itself being stored).
#: Both additive only: no field moved, no field changed meaning, and nothing
#: became required. A 1.2.0 consumer parses a 1.3.0 event and sees a key it
#: does not recognise, which is the case its JSON parser already handles.
#: Anything that pins an exact string rather than a lower bound will need
#: updating, which is why this is a minor bump and not a patch.
#:
#: 1.4.0 adds optional file digests on tool events (`tool.file_digest`,
#: `tool.digests`) and on guard events (`net.file_digest`), which is what the
#: entity index joins on (#539). Additive in the same two senses as 1.3.0, and
#: narrower in a third: what is added is a hash, never file content, so a 1.3.0
#: consumer that ignores the keys loses no evidence it had before.
SCHEMA_VERSION = "1.4.0"

_TOPIC_ACTION: dict[str, tuple[str, str]] = {
    RUN_STARTED: ("session_start", "success"),
    RUN_COMPLETED: ("session_end", "success"),
    RUN_FAILED: ("session_end", "error"),
    RUN_TERMINATED: ("session_end", "denied"),
    RUN_WAITING: ("approval_request", "pending"),
    RUN_APPROVAL_GRANTED: ("approval_response", "success"),
    RUN_APPROVAL_DENIED: ("approval_response", "denied"),
    TOOL_CALLED: ("tool_called", "success"),
    TOOL_DENIED: ("tool_called", "denied"),
    DRIVER_MOUNTED: ("config_change", "success"),
    DRIVER_FAILED: ("config_change", "error"),
}

_AUDIT_TOPICS = frozenset(_TOPIC_ACTION)


def _split_tool(qualified: str) -> tuple[str, str]:
    if "." in qualified:
        driver, name = qualified.split(".", 1)
        return driver, name
    return "", qualified


def _approval_actor(initiator: dict[str, str]) -> dict[str, str]:
    """Human operator resolves the gate; run initiator stays on the same event."""
    return actor_from_initiator({
        "actor_type": "human",
        "trigger": "manual",
        "operator_id": initiator.get("operator_id") or "",
    })


def normalize_outbox_row(row: dict[str, Any]) -> dict[str, Any] | None:
    """Convert one outbox dict (seq, ts, topic, session_id, thread_id, payload) to canonical JSON."""
    topic = row.get("topic", "")
    if topic not in _AUDIT_TOPICS:
        return None

    payload = row.get("payload") or {}
    thread_id = str(row.get("thread_id") or "")
    action_type, default_outcome = _TOPIC_ACTION[topic]
    reason = str(payload.get("reason") or payload.get("error") or "")
    outcome = default_outcome
    if topic == RUN_FAILED:
        outcome = "error"
    elif topic == TOOL_DENIED:
        outcome = "denied"

    skill = str(payload.get("skill") or payload.get("skill_name") or "")
    tool_qualified = str(payload.get("tool") or "")
    driver_name, tool_name = _split_tool(tool_qualified)

    initiator = resolve_initiator(payload, thread_id)

    if topic in (RUN_APPROVAL_GRANTED, RUN_APPROVAL_DENIED):
        actor = _approval_actor(initiator)
    else:
        actor = actor_from_initiator(initiator)

    event: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "event_id": str(uuid.uuid4()),
        "seq": row.get("seq"),
        "session_id": row.get("session_id") or "",
        "correlation_id": thread_id,
        "timestamp_utc": row.get("ts") or "",
        **identity_fields(),
        "source_topic": topic,
        "initiator": initiator,
        "actor": actor,
        "action": {
            "type": action_type,
            "outcome": outcome,
            "reason": reason,
        },
        "agent": {
            "name": "agentmetry",
            "skill_id": skill,
        },
    }

    if tool_qualified:
        args_hash = payload.get("arguments_sha256") or ""
        event["tool"] = {
            "name": tool_name or tool_qualified,
            "qualified": tool_qualified,
            "server": driver_name,
            "input_redaction": "hash",
            "input_hash": args_hash,
            "parameters_redacted": True,
        }
        mitre = get_mitre_mapping(tool_qualified)
        if mitre:
            event["tool"]["mitre"] = mitre
        attach_atlas(event["tool"])

    if topic == RUN_WAITING:
        gated = payload.get("gated_action")
        if isinstance(gated, dict) and gated.get("tool"):
            event["gated_action"] = {
                "tool": str(gated.get("tool") or ""),
                "server": str(gated.get("server") or ""),
                "input_hash": str(gated.get("input_hash") or ""),
            }

    if topic in (DRIVER_MOUNTED, DRIVER_FAILED):
        event["mcp"] = {
            "server_id": str(payload.get("driver") or ""),
            "tools": payload.get("tools") or [],
        }
        event["initiator"] = resolve_initiator({"triggered_by": "manual"})
        event["actor"] = actor_from_initiator(event["initiator"])

    if topic == RUN_APPROVAL_GRANTED and payload.get("edited"):
        event["action"]["reason"] = "approved_with_edit"

    workspace = str(payload.get("workspace_sha256") or "").strip()[:64]
    if workspace:
        event["workspace_sha256"] = workspace

    event["model"] = {"id": "siem", "provider": "agentmetry"}

    return event


def normalize_arguments_for_audit(arguments: dict[str, Any]) -> str:
    """Digest of tool arguments for host publish payloads (keyed when a fleet key is set)."""
    from agentmetry.core.audit.hashing import arguments_fingerprint

    return arguments_fingerprint(arguments)[0]
