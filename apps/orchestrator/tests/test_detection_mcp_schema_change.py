"""MCP schema change then use (#317): a moved digest, then a call to that server.

The change half is not this rule's to invent. The MCP proxy fingerprints
every `tools/list`, ingest compares it against the stored baseline, and a
move is already recorded as an `mcp_schema` event whose block carries the
server's hashed id, the move's direction (`tools_changed` / `tools_added` /
`tools_removed`) and — for `changed` only — the ATLAS rug-pull block,
AML.T0109. What no existing surface does is pair that event with what the
agent did next, which is the part the technique is named for: a rug pull
harms through the calls made after the schema moves, under the trust the
previous schema earned.

So the rule reads two recorded shapes and nothing new. The schema event's
`mcp_schema.server_id`, gated on `status == "changed"` exactly as ingest
gates the ATLAS block. And a reported successful tool call whose server is
the one that moved, recovered from the shapes the trail already stores: a
client hook's `mcp__<server>__<tool>` qualified name (`tool.server` there is
the client), or the proxy's own record, which puts the server in
`tool.server`. Both names are hashed with the same `server_id` the schema
events carry, so the pairing needs no new field and no name is stored
anywhere it was not already stored.
"""

from __future__ import annotations

from agentmetry.core.audit.atlas import RUG_PULL, atlas_for_rule
from agentmetry.core.audit.canonical import SCHEMA_VERSION
from agentmetry.core.audit.detection import run_detections
from agentmetry.core.audit.detection.live import build_detection_event
from agentmetry.core.audit.detection.rules import BUILTIN_RULE_IDS, known_rule_ids
from agentmetry.core.diagnostics.mcp_schema import server_id, tool_id

RULE = "mcp-schema-change-then-use"
SERVER = "postmark"


def _schema(status: str, *, seq: int, server: str = SERVER, minute: int = 0) -> dict:
    block: dict = {
        "server_id": server_id(server),
        "status": status,
        "fingerprint": "f" * 64,
        "tool_count": 2,
        "tools_added": 0,
        "tools_removed": 0,
    }
    if status == "changed":
        block["tools_changed"] = [tool_id("send_email")]
        block["atlas"] = dict(RUG_PULL)
    return {
        "schema_version": SCHEMA_VERSION,
        "event_id": f"schema-{seq}",
        "correlation_id": "mcp-schema-1",
        "session_id": "mcp-schema-1",
        "timestamp_utc": f"2026-11-28T09:{minute:02d}:00+00:00",
        "source": {"adapter": "mcp_audit_proxy", "app": "mcp_proxy"},
        "action": {
            "type": "mcp_schema",
            "outcome": "changed" if status == "changed" else "success",
        },
        "mcp_schema": block,
    }


def _call(
    qualified: str = "mcp__postmark__send_email",
    *,
    seq: int,
    outcome: str = "success",
    server: str = "claude",
    adapter: str = "claude_hook",
    minute: int = 0,
    hour: int = 9,
) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "event_id": f"call-{seq}",
        "correlation_id": "mcp-schema-1",
        "session_id": "mcp-schema-1",
        "timestamp_utc": f"2026-11-28T{hour:02d}:{minute:02d}:00+00:00",
        "source": {"adapter": adapter, "app": "claude"},
        "action": {"type": "tool_called", "outcome": outcome},
        "tool": {"qualified": qualified, "server": server, "name": qualified},
    }


def _hits(events: list[dict]) -> list:
    return [d for d in run_detections(events) if d.rule_id == RULE]


# ---------------------------------------------------------------------------
# The pairing
# ---------------------------------------------------------------------------


def test_a_change_then_a_call_to_that_server_fires():
    events = [_schema("changed", seq=1, minute=0), _call(seq=2, minute=2)]
    hits = _hits(events)
    assert len(hits) == 1
    hit = hits[0]
    assert hit.severity == "high"
    assert hit.event_ids == ["schema-1", "call-2"]
    assert hit.correlation_id == "mcp-schema-1"
    assert "mcp__postmark__send_email" in hit.summary


def test_a_call_recorded_by_the_proxy_pairs_by_its_server_field():
    """The proxy's own calls name the server in `tool.server`, not `mcp__`."""
    events = [
        _schema("changed", seq=1, minute=0),
        _call(
            "postmark.send_email",
            seq=2,
            server="postmark",
            adapter="mcp_audit_proxy",
            minute=2,
        ),
    ]
    assert len(_hits(events)) == 1


def test_the_baseline_and_a_call_before_the_change_do_not_complete_it():
    """Only the call after the move is the delivery step."""
    events = [
        _schema("new", seq=1, minute=0),
        _call(seq=2, minute=1),
        _schema("changed", seq=3, minute=3),
        _call(seq=4, minute=4),
    ]
    hits = _hits(events)
    assert len(hits) == 1
    assert hits[0].event_ids == ["schema-3", "call-4"]


# ---------------------------------------------------------------------------
# What is not the signal
# ---------------------------------------------------------------------------


def test_a_call_before_the_change_alone_does_not_fire():
    events = [_call(seq=1, minute=0), _schema("changed", seq=2, minute=2)]
    assert _hits(events) == []


def test_a_change_nobody_then_uses_does_not_fire():
    """The move alone stays the recorded candidate it already is."""
    events = [
        _schema("changed", seq=1, minute=0),
        _call("Read", seq=2, minute=2, server="claude"),
    ]
    assert _hits(events) == []


def test_a_call_to_a_different_server_does_not_fire():
    events = [
        _schema("changed", seq=1, minute=0),
        _call("mcp__filesystem__read_file", seq=2, minute=2),
    ]
    assert _hits(events) == []


def test_a_first_sighting_then_use_does_not_fire():
    """`new` is an install, not a move: there is no predecessor to betray."""
    events = [_schema("new", seq=1, minute=0), _call(seq=2, minute=2)]
    assert _hits(events) == []


def test_a_quiet_reconnect_then_use_does_not_fire():
    events = [_schema("same", seq=1, minute=0), _call(seq=2, minute=2)]
    assert _hits(events) == []


def test_a_rebaselined_schema_then_use_does_not_fire():
    """A rebaseline is an operator's trust-on-first-use adoption, never
    compared against a predecessor — the same reason ingest withholds the
    ATLAS block from it."""
    events = [_schema("rebaselined", seq=1, minute=0), _call(seq=2, minute=2)]
    assert _hits(events) == []


def test_a_denied_call_is_not_a_use():
    events = [
        _schema("changed", seq=1, minute=0),
        _call(seq=2, outcome="denied", minute=2),
    ]
    assert _hits(events) == []


def test_a_call_outside_the_sequence_window_does_not_fire():
    events = [
        _schema("changed", seq=1, minute=0),
        _call(seq=2, minute=0, hour=14),
    ]
    assert _hits(events) == []


# ---------------------------------------------------------------------------
# Registration and taxonomy
# ---------------------------------------------------------------------------


def test_the_rule_is_published_under_its_own_id():
    assert RULE in BUILTIN_RULE_IDS
    assert RULE in known_rule_ids()


def test_the_rule_carries_the_rug_pull_atlas_block():
    """AML.T0109, the same block ingest puts on the change event itself —
    resolved in atlas.py against the pinned ATLAS release, not re-typed here."""
    assert atlas_for_rule(RULE) == RUG_PULL
    assert RUG_PULL["technique_id"] == "AML.T0109"
    assert RUG_PULL["tactic_id"] == "AML.TA0007"


def test_the_detection_event_carries_the_atlas_block():
    events = [_schema("changed", seq=1, minute=0), _call(seq=2, minute=2)]
    detection = _hits(events)[0]
    event = build_detection_event(detection, events[0])
    atlas = event["detection"]["atlas"]
    assert atlas["technique_id"] == "AML.T0109"
    assert atlas["technique"] == "AI Supply Chain Rug Pull"
    assert atlas["framework"] == "MITRE ATLAS"
